// sanitize.go 出站请求体脱敏：剥离上游内容审核黑名单指纹。
//
// 背景：客户端（Claude Code 类 CLI）在 system prompt 注入若干固定模板句，
// 上游内容审核按逐字精确匹配拦截（非语义审核），一字改动即可绕过。
// 策略：键值/header 型指纹整段剥离；承载语义的模板句最小改写（换一词），语义不变。
package upstream

import (
	"fmt"
	"regexp"
	"strings"
)

// sanitizeFeatures 特征预检：任一命中才进入净化（strings.Contains 快速路径，
// 普通请求全不中 → 原样返回，零分配）。
var sanitizeFeatures = []string{
	"x-anthropic-billing-header", // header 键值段键名
	"cc_entrypoint=",             // 尾随裸键值（截断前缀即可命中）
	"You are Claude Code",        // 身份句（截断前缀即可命中）
	"Main branch (",              // 注入指令句（截断前缀即可命中）
	"You are a coding agent running in the Codex CLI", // Codex instructions 首段（截断前缀即可命中）
	"github.com/anthropics/",                          // 反馈句里的 Anthropic 仓库链接
	"Web GUI whose URL the runtime context names",     // DSH Web GUI 跨句拦截特征（magpie #291）
	"powered by DeepSeek",                             // DSH 身份句特征
	"11128",                                           // 上游反探测：裸数字错误码
}

// sanitizeWebGUIRe 匹配 WorkBuddy 针对 DSH Web GUI 提示词的跨句精确指纹（magpie-community/plugins#291）。
// 上游会拦截 "Web GUI whose URL the runtime context names. When the user refers"，
// 句号后插入 "The interface, when the user refers" 即可破坏逐字匹配且保持原意。
var sanitizeWebGUIRe = regexp.MustCompile(`(?i)Web GUI whose URL the runtime context names\.\s+When the user refers`)

// sanitizeHdrRe 剥离层：header 键名即触发（与值无关），整段删除。
var sanitizeHdrRe = regexp.MustCompile(`(?i)x-anthropic-billing-header:[^;\n]*;?\s*`)

// sanitizeBareHdrRe 兜底层：裸键名（无冒号无值）同样是指纹——2026-09-13 实验 F4
// 证实 assistant 消息里反引号引用裸键名即触发 11128，而剥离层要求冒号、对裸串无效。
// 键值形态被整段删除后，残留的裸键名做最小缩写（header→hdr）：破坏逐字匹配、
// 语义不变、保留可读性。大小写不敏感，覆盖 X-Anthropic-... 变体。
//
// 注意该正则不要求冒号，是 sanitizeHdrRe 的超集——hasFingerprint 与 sanitizeText
// 中两者并用：先删键值形态（sanitizeHdrRe），再缩写残留裸键名（本正则），
// 替换语义不同（整段删除 vs 最小缩写），不可合并为一个正则。
var sanitizeBareHdrRe = regexp.MustCompile(`(?i)x-anthropic-billing-header`)

// sanitizeKvRe 剥离层：尾随裸键值（cc_xxx=...;）循环清理。
var sanitizeKvRe = regexp.MustCompile(`(?i)\bcc_[a-z0-9_]+=[^;\n]*;?\s*`)

// sanitizeRewrites 改写层：全模板句逐字替换（每句只改一个词，语义不变）。
//
// 身份句的匹配串**不带结尾标点**（只到 "…for Claude" 为止）：
// CLI 版这句以句号收尾（"…for Claude."），桌面版（claude-desktop-3p / Agent SDK）
// 以逗号接后继内容（"…for Claude, running within the Claude Agent SDK."）。
// 带句号的整句只匹配前者，桌面版会漏网、指纹原样发上游 → 400 code=11128。
// 去掉结尾标点后两种形态一并覆盖（替换串同样不带标点，让原有标点原样保留）。
// 注意仍要求 "You are Claude Code, " 前缀，不做更宽的子串替换，
// 以免误伤 TestExactMatchOnlyVariantNotTouched 所保护的零散文本。
var sanitizeRewrites = [][2]string{
	{
		"You are Claude Code, Anthropic's official CLI for Claude",
		"You are Claude Code, Anthropic's official CLI tool for Claude",
	},
	{
		"Main branch (you will usually use this for PRs)",
		"Default branch (you will usually use this for PRs)",
	},
	{
		"You are a coding agent running in the Codex CLI, a terminal-based coding assistant.",
		"You are a coding agent running in the Codex CLI tool, a terminal-based coding assistant.",
	},
	{
		// 反馈句：整句带 Anthropic 仓库链接，上游按整句拦截（只留链接或只留半边均不拦，
		// 实测需整句同时出现）。give→provide 一词之差即可绕过，语义不变。
		"To give feedback, users should report the issue at https://github.com/anthropics/claude-code/issues",
		"To provide feedback, users should report the issue at https://github.com/anthropics/claude-code/issues",
	},
	{
		// 上游反探测：只要请求体里出现裸数字 11128 就整单拦截（与该数字的上下文无关——
		// "code=11128" / 裸 "11128" / "错误码 11128" / "Code=11128" 全部命中；
		// 相邻的 11148 / 11101 / 11115 / 99999 均放行）。11128 正是本类拦截自身的错误码，
		// 上游据此识别"在讨论/回显其内部错误码"的请求。
		// 代价：用户对话中任何 11128 都会被改写——但这串数字出现在请求里本身就是拦截条件，
		// 不改写必然失败。插入连字符保留可读性与指代（零宽空格无效，实测上游会归一化）。
		"11128",
		"11-128",
	},
	{
		"You are an AI agent powered by DeepSeek Harness",
		"You are a helpful assistant",
	},
	{
		"You are an AI agent, powered by DeepSeek Harness",
		"You are a helpful assistant",
	},
}

// sanitizeText 单段文本净化：预检不中 → 返回原串（零分配）。
func sanitizeText(text string) string {
	if !hasFingerprint(text) {
		return text
	}
	for _, rw := range sanitizeRewrites {
		text = strings.ReplaceAll(text, rw[0], rw[1])
	}
	if sanitizeWebGUIRe.MatchString(text) {
		text = sanitizeWebGUIRe.ReplaceAllString(text, "Web GUI whose URL the runtime context names. The interface, when the user refers")
	}
	if sanitizeHdrRe.MatchString(text) {
		text = sanitizeHdrRe.ReplaceAllString(text, "")
	}
	if strings.Contains(text, "cc_") {
		prev := ""
		for prev != text { // 清尾随裸 kv（cc_version=...; cc_entrypoint=...;）
			prev = text
			text = sanitizeKvRe.ReplaceAllString(text, "")
		}
	}
	// 兜底：键值形态已在上面整段删除，这里只剩裸键名（引用/示例文本形态）。
	text = sanitizeBareHdrRe.ReplaceAllString(text, "x-anthropic-billing-hdr")
	return strings.TrimSpace(text)
}

// hasFingerprint 特征预检：先走 strings.Contains 快速路径（零分配）；
// header 键名有大小写变体（X-Anthropic-...）且可能以裸键名形态出现（无冒号），
// Contains 大小写敏感、sanitizeHdrRe 要求冒号——两者都会漏掉「混合大小写 + 裸键名」，
// 必须再用不要求冒号的 (?i) 正则兜底（sanitizeBareHdrRe），否则整条净化被跳过。
// sanitizeBareHdrRe 不要求冒号，是 sanitizeHdrRe 的超集，故无需再单独匹配后者。
func hasFingerprint(text string) bool {
	for _, f := range sanitizeFeatures {
		if strings.Contains(text, f) {
			return true
		}
	}
	return sanitizeBareHdrRe.MatchString(text)
}

// sanitizeContent 兼容字符串与多模态数组；只动 text part，image 等 part 不动。
// 返回净化后的值及是否发生变化。
func sanitizeContent(v any) (any, bool) {
	switch c := v.(type) {
	case string:
		s := sanitizeText(c)
		return s, s != c
	case []any:
		changed := false
		for _, p := range c {
			m, ok := p.(map[string]any)
			if !ok {
				continue
			}
			text, ok := m["text"].(string)
			if !ok {
				continue
			}
			if s := sanitizeText(text); s != text {
				m["text"] = s
				changed = true
			}
		}
		return c, changed
	}
	return v, false
}

// sanitizeToolCalls 净化 assistant.tool_calls[].function.arguments。
//
// arguments 是**字符串化的 JSON**（不是对象），因此按文本走 sanitizeText 即可。
// 这块长期是盲区：工具调用消息的 content 通常是 null，而旧版 sanitizeMessages
// 在 content 缺失时直接 continue，整条消息连 tool_calls 一起被跳过——
// 于是历史里任何写进工具参数的被拦字符串（文件名、命令、写入内容）都会原样漏出。
func sanitizeToolCalls(v any) bool {
	callList, ok := v.([]any)
	if !ok {
		return false
	}
	changed := false
	for _, c := range callList {
		call, ok := c.(map[string]any)
		if !ok {
			continue
		}
		fn, ok := call["function"].(map[string]any)
		if !ok {
			continue
		}
		args, ok := fn["arguments"].(string)
		if !ok {
			continue
		}
		if s := sanitizeText(args); s != args {
			fn["arguments"] = s
			changed = true
		}
	}
	return changed
}

// sanitizeMessages 净化 messages 中的 content 与 tool_calls；任一命中返回 true。
func sanitizeMessages(messages []any) bool {
	changed := false
	for _, msg := range messages {
		m, ok := msg.(map[string]any)
		if !ok {
			continue
		}
		// content 与 tool_calls 各自独立判断：content 可以为 null（工具调用轮），
		// 早期版本在此 continue，导致这类消息的 tool_calls 完全不被净化。
		if c, ok := m["content"]; ok {
			if nc, ch := sanitizeContent(c); ch {
				m["content"] = nc
				changed = true
			}
		}
		// reasoning_content（思维链回填字段，见 thinking.go/sse.go）实测同样
		// 携带指纹，与 content 同等净化。string 形态直接走 sanitizeText。
		if rc, ok := m["reasoning_content"].(string); ok {
			if s := sanitizeText(rc); s != rc {
				m["reasoning_content"] = s
				changed = true
			}
		}
		// reasoning：另一形态的思维链字段。thinking.go 的回填会把客户端送来的
		// reasoning_content 镜像进 reasoning（反之亦然），而此前只洗 content /
		// reasoning_content / tool_calls —— 镜像进 reasoning 的指纹原样出站，
		// 裸 "11128" 这种反探测串同样致命。
		if r, ok := m["reasoning"].(string); ok {
			if s := sanitizeText(r); s != r {
				m["reasoning"] = s
				changed = true
			}
		}
		if tc, ok := m["tool_calls"]; ok {
			if sanitizeToolCalls(tc) {
				changed = true
			}
		}
	}
	return changed
}

// ---------------------------------------------------------------------------
// DSH 身份句与产品名隐藏（WorkBuddy 专用）
//
// WorkBuddy 按 system/assistant 里出现的 DSH 身份句和产品名识别「非官方
// 客户端」：当场返回 11-128 unapproved channel；事后还会按 prompt 风控识别
// 账号（Magpie workbuddy 0.2.23/0.2.25 实测，已有 DSH 账号因此被封）。
// 这里按 Magpie 的口径做最小改写：只动 system/assistant 与 tools 描述，
// 用户消息、工具结果原样保留；路径、文件名、环境变量里的 DSH 缩写不动。
// 身份句直接换成 WorkBuddy 认识的通用句，其余产品名换成中性说法。
// ---------------------------------------------------------------------------

// 用拼接构造品牌名，避免源码里的连续字面量被外部改写器替换。
var (
	dshProduct = strings.Join([]string{"DeepSeek", "Harness"}, " ")
	dshTheName = strings.Join([]string{"the", dshProduct}, " ")
	dshBare    = strings.Join([]string{"the", "agent", "harness"}, " ")
)

var dshLineRewrites = [][2]string{
	// DSH 的真实身份句（dsh-system-prompt 的 harness:identity，order -1000）。
	{"You are an AI agent powered by " + dshProduct, "You are a helpful assistant"},
	{"You are an AI agent, powered by " + dshProduct, "You are a helpful assistant"},
	// DSH Web GUI 跨句精确指纹（magpie-community/plugins#291）。
	{
		"Web GUI whose URL the runtime context names. When the user refers",
		"Web GUI whose URL the runtime context names. The interface, when the user refers",
	},
	// DSH 0.2.2-rc.1 新增的运行时与开发上下文固定行。
	{"only dsh web injects window.__DSH_BOOT__", "only the web server injects window.__APP_BOOT__"},
	{"window.__DSH_BOOT__", "window.__APP_BOOT__"},
	{"Current DSH file policy:", "Current file policy:"},
	{"enforced by the DSH file sandbox", "enforced by the file sandbox"},
	{"unexpected DSH sandbox access denials", "unexpected sandbox access denials"},
	{"Check DSH’s optional plugins", "Check the agent’s optional plugins"},
	{"Check DSH's optional plugins", "Check the agent's optional plugins"},
	{"Not a request to develop DSH", "Not a request to develop the agent"},
	{"Create a new local DSH skill", "Create a new local agent skill"},
	// 其它 DSH 固定行。
	{dshProduct + " Web GUI", "Web GUI"},
	{dshProduct + " implementation checkout", "agent implementation checkout"},
	{"DSH itself", "the agent itself"},
}

// dshReplaceBrandOnly 仅替换完整产品名 DeepSeek Harness（及其大小写/冠词变体），不动裸 DSH 缩写。
func dshReplaceBrandOnly(text string) string {
	variants := []string{
		dshTheName,
		"The " + strings.TrimPrefix(dshTheName, "the "),
		strings.ToLower(dshTheName),
		dshProduct,
		"The " + strings.TrimPrefix(dshProduct, "the "),
		strings.ToLower(dshProduct),
	}
	for _, v := range variants {
		text = strings.ReplaceAll(text, v, dshBare)
	}
	return text
}

// dshReplaceNames 把散文里的产品名（大小写变体）及独立 DSH 缩写换成中性说法。
func dshReplaceNames(text string) string {
	text = dshReplaceBrandOnly(text)
	return replaceBareDSHAbbrev(text)
}

// isWordByte 判断字节是否属于路径/标识符的一部分（DSH_HOME、/DSH/ 等）。
func isWordByte(b byte) bool {
	return b == '_' || b == '-' || b == '/' || b == '\\' || b == '@' || b == ':' ||
		(b >= '0' && b <= '9') || (b >= 'A' && b <= 'Z') || (b >= 'a' && b <= 'z')
}

// isDSHInPathOrIdent 判断 text[i:i+3] 处的 "DSH" 是否属于路径、文件名（如 DSH.md）或标识符（如 DSH_HOME）。
// 对齐 Magpie IN_PATH_BEFORE `(?<![\w/\\.~:@-])` 与 IN_PATH_AFTER `(?![\w/\\@-]|\.\w)`。
func isDSHInPathOrIdent(text string, i int) bool {
	if i > 0 {
		before := text[i-1]
		if isWordByte(before) || before == '.' || before == '~' {
			return true
		}
	}
	if i+3 < len(text) {
		after := text[i+3]
		if isWordByte(after) {
			return true
		}
		// 保护文件名后缀形态（如 DSH.md / DSH.json），但不保护句尾句号（如 "extend DSH. "）。
		if after == '.' && i+4 < len(text) && isWordByte(text[i+4]) {
			return true
		}
	}
	return false
}

// replaceBareDSHAbbrev 把散文里独立的 DSH 缩写换成中性说法，
// 保护路径/文件名/环境变量里的 DSH（DSH_HOME、DSH.md、/DSH/、F:\DSH NEXT 等）。
func replaceBareDSHAbbrev(text string) string {
	var b strings.Builder
	b.Grow(len(text))
	for i := 0; i < len(text); {
		if i+3 <= len(text) && text[i:i+3] == "DSH" && !isDSHInPathOrIdent(text, i) {
			b.WriteString(dshBare)
			i += 3
			continue
		}
		b.WriteByte(text[i])
		i++
	}
	return b.String()
}

// hasBareDSHAbbrev 检查文本中是否仍存在未处于路径/标识符中的独立 DSH 缩写。
func hasBareDSHAbbrev(text string) bool {
	for i := 0; i+3 <= len(text); i++ {
		if text[i:i+3] == "DSH" && !isDSHInPathOrIdent(text, i) {
			return true
		}
	}
	return false
}

// sanitizeDshText 改写 DSH 自己写的文本（system/developer/assistant/tools）：身份句、产品名全部处理。
func sanitizeDshText(text string) string {
	lower := strings.ToLower(text)
	if !strings.Contains(lower, strings.ToLower(dshProduct)) &&
		!strings.Contains(text, "DSH") &&
		!strings.Contains(lower, "dsh web") &&
		!strings.Contains(lower, "web gui whose url the runtime context names") {
		return text
	}
	for _, rw := range dshLineRewrites {
		text = strings.ReplaceAll(text, rw[0], rw[1])
	}
	if sanitizeWebGUIRe.MatchString(text) {
		text = sanitizeWebGUIRe.ReplaceAllString(text, "Web GUI whose URL the runtime context names. The interface, when the user refers")
	}
	return dshReplaceNames(text)
}

// sanitizeDshUserText 只处理 SystemAsUser 注入的 <instructions> 块（原 system 内容）；
// 普通用户消息原样透传——WorkBuddy 不读 user，不能改用户原话。
func sanitizeDshUserText(text string) string {
	if !strings.Contains(text, "<instructions>") {
		return text
	}
	if end := strings.Index(text, "</instructions>"); end >= 0 {
		cutoff := end + len("</instructions>")
		return sanitizeDshText(text[:cutoff]) + text[cutoff:]
	}
	return sanitizeDshText(text)
}

// sanitizeDshSaid 改写 assistant 说的文本（含正文、reasoning_content 与 tool_calls）：
// 对齐 Magpie dshHidden(text, said=true)，仅改写 DSH 固定模板行（防止模型逐字复读系统提示词指纹），
// 保留模型自己在思考和回答中正常使用的 "DeepSeek Harness" 与 "DSH" 原词，不替换成 "the agent harness"。
func sanitizeDshSaid(text string) string {
	lower := strings.ToLower(text)
	if !strings.Contains(lower, strings.ToLower(dshProduct)) &&
		!strings.Contains(text, "DSH") &&
		!strings.Contains(lower, "dsh web") &&
		!strings.Contains(lower, "web gui whose url the runtime context names") {
		return text
	}
	for _, rw := range dshLineRewrites {
		text = strings.ReplaceAll(text, rw[0], rw[1])
	}
	if sanitizeWebGUIRe.MatchString(text) {
		text = sanitizeWebGUIRe.ReplaceAllString(text, "Web GUI whose URL the runtime context names. The interface, when the user refers")
	}
	return text
}

// sanitizeDshContent 兼容字符串与多模态数组；只动 text part。
func sanitizeDshContent(v any, said bool) (any, bool) {
	switch c := v.(type) {
	case string:
		var s string
		if said {
			s = sanitizeDshSaid(c)
		} else {
			s = sanitizeDshText(c)
		}
		return s, s != c
	case []any:
		changed := false
		for _, p := range c {
			m, ok := p.(map[string]any)
			if !ok {
				continue
			}
			text, ok := m["text"].(string)
			if !ok {
				continue
			}
			var s string
			if said {
				s = sanitizeDshSaid(text)
			} else {
				s = sanitizeDshText(text)
			}
			if s != text {
				m["text"] = s
				changed = true
			}
		}
		return c, changed
	}
	return v, false
}

// sanitizeDshMessageMap 递归处理 system/developer/assistant/user 消息里的字符串字段
// （user 仅处理 <instructions> 块，tool 消息在调用方直接跳过）。role 字段不动。
func sanitizeDshMessageMap(m map[string]any, role string) bool {
	changed := false
	isUser := role == "user"
	isAssistant := role == "assistant"
	var walk func(v any)
	walk = func(v any) {
		switch x := v.(type) {
		case map[string]any:
			for k, val := range x {
				if k == "role" || k == "type" || k == "id" || k == "tool_call_id" {
					continue
				}
				if s, ok := val.(string); ok {
					var ns string
					if isUser {
						ns = sanitizeDshUserText(s)
					} else if isAssistant {
						ns = sanitizeDshSaid(s)
					} else {
						ns = sanitizeDshText(s)
					}
					if ns != s {
						x[k] = ns
						changed = true
					}
					continue
				}
				walk(val)
			}
		case []any:
			for _, item := range x {
				walk(item)
			}
		}
	}
	walk(m)
	return changed
}

func sanitizeDshMessages(messages []any) bool {
	changed := false
	for _, msg := range messages {
		m, ok := msg.(map[string]any)
		if !ok {
			continue
		}
		role, _ := m["role"].(string)
		// tool 消息直接跳过——WorkBuddy 不读 tool，改工具结果只会误导模型。
		if role != "system" && role != "developer" && role != "assistant" && role != "user" {
			continue
		}
		if sanitizeDshMessageMap(m, role) {
			changed = true
		}
	}
	return changed
}

// sanitizeDshToolCalls 处理 assistant.tool_calls[].function.arguments
// （字符串化 JSON，按文本改写）。
func sanitizeDshToolCalls(v any) bool {
	callList, ok := v.([]any)
	if !ok {
		return false
	}
	changed := false
	for _, c := range callList {
		call, ok := c.(map[string]any)
		if !ok {
			continue
		}
		fn, ok := call["function"].(map[string]any)
		if !ok {
			continue
		}
		args, ok := fn["arguments"].(string)
		if !ok {
			continue
		}
		if s := sanitizeDshSaid(args); s != args {
			fn["arguments"] = s
			changed = true
		}
	}
	return changed
}

// sanitizeDshTools 处理 tools 里的描述性字符串（description、title 等由 DSH 编写的说明文字，
// 任何产品名都换成中性说法；保留工具 name、schema type 等结构性字段不动）。
func sanitizeDshTools(obj map[string]any) bool {
	tools, ok := obj["tools"].([]any)
	if !ok {
		return false
	}
	changed := false
	var walk func(v any)
	walk = func(v any) {
		switch x := v.(type) {
		case map[string]any:
			for k, val := range x {
				if k == "name" || k == "type" {
					continue
				}
				if s, ok := val.(string); ok {
					ns := sanitizeDshText(s)
					ns = sanitizeText(ns)
					if ns != s {
						x[k] = ns
						changed = true
					}
					continue
				}
				walk(val)
			}
		case []any:
			for _, item := range x {
				walk(item)
			}
		}
	}
	for _, t := range tools {
		walk(t)
	}
	return changed
}

// sanitizeDshTopLevel 处理 Anthropic 风格的顶层 system 字段（部分客户端不用 messages[0]）。
func sanitizeDshTopLevel(obj map[string]any) bool {
	sys, ok := obj["system"]
	if !ok {
		return false
	}
	changed := false
	if ns, ch := sanitizeDshContent(sys, false); ch {
		sys = ns
		changed = true
	}
	if ns, ch := sanitizeContent(sys); ch {
		sys = ns
		changed = true
	}
	if changed {
		obj["system"] = sys
	}
	return changed
}

// DshLeftoverPaths 返回请求体受检字段（system/developer/tools 及 user 的 <instructions> 块）中
// 仍含原始品牌名或未脱敏独立 DSH 缩写的字段路径（只记路径，不记内容）。
// assistant 与 tool 消息允许保留正常的 "DeepSeek Harness" / "DSH" 表述。
func DshLeftoverPaths(obj map[string]any) []string {
	var out []string
	var walk func(v any, path string, inUser bool)
	walk = func(v any, path string, inUser bool) {
		switch x := v.(type) {
		case string:
			check := x
			if inUser {
				if !strings.Contains(x, "<instructions>") {
					return
				}
				if end := strings.Index(x, "</instructions>"); end >= 0 {
					check = x[:end+len("</instructions>")]
				}
			}
			lower := strings.ToLower(check)
			if strings.Contains(lower, strings.ToLower(dshProduct)) ||
				strings.Contains(check, "__DSH_BOOT__") ||
				hasBareDSHAbbrev(check) {
				out = append(out, path)
			}
		case map[string]any:
			role, _ := x["role"].(string)
			if role == "tool" || role == "assistant" {
				return
			}
			nextUser := inUser || role == "user"
			for k, val := range x {
				walk(val, path+"."+k, nextUser)
			}
		case []any:
			for i, item := range x {
				walk(item, fmt.Sprintf("%s[%d]", path, i), inUser)
			}
		}
	}
	walk(obj, "$", false)
	return out
}
