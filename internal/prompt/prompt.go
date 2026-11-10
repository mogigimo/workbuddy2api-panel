// Package prompt 提供网关自有系统提示词：内置默认 + 文件覆盖 + 降级中性提示词。
//
// 背景：客户端（Claude Code/Codex 等 CLI）在 system prompt 注入固定模板句，
// 上游内容审核按逐字精确匹配误杀合法流量（issue #36/PR39 的 11128）。
// 方案：网关在出站前用自有系统提示词替换客户端 system/developer 消息，
// 从源头消灭 system 来源的指纹误报（用户/assistant 消息里的指纹串仍由
// internal/upstream/sanitize.go 清洗，两层叠加、互不替代）。
package prompt

import (
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"sync"
)

//go:embed defaultprompt.md
var defaultPrompt string

// Degraded 降级提示词：误报处理用，刻意极简中性。
//
// 触发场景：passthrough 模式下请求被上游内容策略拦截（HTTP 400 + 审核文案），
// 判定为指纹误报后换最小中性提示词重试一次。非对抗框架——只用于绕开
// system 来源的误报，不改变用户指令的合法性语义。
const Degraded = "You are a helpful assistant. Respond in the user's language, follow the user's instructions, and be direct and concise."

// Load 按 mode 与 file 加载系统提示词文本。
//   - file 非空 → 读文件（不存在/读失败返回 error，调用方 fail fast）；
//   - file 空 → 返回内置 defaultPrompt。
//
// mode 在此仅做透传记录（实际 custom/passthrough 路由由调用方决定），
// Load 只负责"拿到一段提示词文本"，不关心路由语义。
func Load(mode, file string) (string, error) {
	if file == "" {
		return defaultPrompt, nil
	}
	raw, err := os.ReadFile(file)
	if err != nil {
		return "", fmt.Errorf("prompt file %s: %w", file, err)
	}
	return string(raw), nil
}

// Rewrite 解析 OpenAI 请求体并替换系统提示词：
//   - 删除 messages 中所有 role 为 system/developer 的消息；
//   - 在 messages 头部插入一条 {"role":"system","content":systemPrompt}；
//   - 其余字段与 user/assistant/tool 消息逐字不动。
//
// 解析失败 → 原样返回（绝不失败）：Rewrite 是出站改写的关键路径，
// 任何解析错误都不应阻塞请求转发，让上游按其原始语义处理。
func Rewrite(body []byte, systemPrompt string) []byte {
	if len(body) == 0 || systemPrompt == "" {
		return body
	}
	var obj map[string]any
	if err := json.Unmarshal(body, &obj); err != nil {
		return body
	}
	msgs, ok := obj["messages"].([]any)
	if !ok {
		// 无 messages 字段或类型不符 → 插入单条 system 后原样保留其余字段。
		obj["messages"] = []any{map[string]any{"role": "system", "content": systemPrompt}}
		if out, err := json.Marshal(obj); err == nil {
			return out
		}
		return body
	}
	// 过滤掉所有 system/developer 消息，保留 user/assistant/tool 及其他角色。
	kept := make([]any, 0, len(msgs)+1)
	for _, m := range msgs {
		mm, ok := m.(map[string]any)
		if !ok {
			kept = append(kept, m)
			continue
		}
		role, _ := mm["role"].(string)
		if role == "system" || role == "developer" {
			continue
		}
		kept = append(kept, m)
	}
	// 头部插入单条 system 消息（prepend 避免整体重排语义）。
	rewritten := append(
		[]any{map[string]any{"role": "system", "content": systemPrompt}},
		kept...,
	)
	obj["messages"] = rewritten
	out, err := json.Marshal(obj)
	if err != nil {
		return body
	}
	return out
}

// Append 解析 OpenAI 请求体并在"开头连续 system/developer 块"之后插入一条
// 网关自有 system 提示词（issue #129 append 模式）：
//   - 开头连续块 = 从 messages[0] 起向后 role 为 system/developer（精确字符串
//     匹配，与 Rewrite 删除口径一致）的消息；遇第一条非 system/developer
//     消息（含非 map 消息、无 role 消息）即停；
//   - 插入点 = 连续块末尾之后（块长 0 时即 messages 最前）；
//   - 所有既有消息（含开头块、中途 system、user/assistant/tool）逐字不动
//     ——客户端项目规范/工具约定与网关提示词并用。
//
// 守卫与 Rewrite 逐条一致：空 body / 空 systemPrompt / 坏 JSON → 原样返回
// （绝不失败）；无 messages 字段 → messages=[网关 system]，其余字段原样。
//
// 边界判定须显式同时匹配 system 与 developer：归一（developer→system）在
// 下游 prepareBody 的 normalizeRoles，Append 执行时开头块里的 developer
// 还是 developer。网关消息角色用 system 而非 developer——上游 role 白名单
// 不含 developer，插 developer 等于制造一次必然归一与多余的 11128 风险窗口。
func Append(body []byte, systemPrompt string) []byte {
	if len(body) == 0 || systemPrompt == "" {
		return body
	}
	var obj map[string]any
	if err := json.Unmarshal(body, &obj); err != nil {
		return body
	}
	msgs, ok := obj["messages"].([]any)
	if !ok {
		// 无 messages 字段或类型不符 → 插入单条 system 后原样保留其余字段。
		obj["messages"] = []any{map[string]any{"role": "system", "content": systemPrompt}}
		if out, err := json.Marshal(obj); err == nil {
			return out
		}
		return body
	}
	// 扫描开头连续 system/developer 块，遇第一条非 system/developer 即停。
	insertAt := 0
	for _, m := range msgs {
		mm, ok := m.(map[string]any)
		if !ok {
			break
		}
		role, _ := mm["role"].(string)
		if role != "system" && role != "developer" {
			break
		}
		insertAt++
	}
	gw := map[string]any{"role": "system", "content": systemPrompt}
	// 已有消息逐字不动：只在插入点拼接，不重排、不改写任何元素。
	rewritten := make([]any, 0, len(msgs)+1)
	rewritten = append(rewritten, msgs[:insertAt]...)
	rewritten = append(rewritten, gw)
	rewritten = append(rewritten, msgs[insertAt:]...)
	obj["messages"] = rewritten
	out, err := json.Marshal(obj)
	if err != nil {
		return body
	}
	return out
}

// DefaultSystem 是 system 搬家且无前置用户预设时留在 system 槽位的中性句：WorkBuddy 要求
// 第一条消息必须是 system（否则 11-128 first message is not system prompt）。
const DefaultSystem = "You are a helpful assistant."

// findBrandIndex 在文本 s 中查找第一个品牌名出现的位置 cut：
// 1. 大小写不敏感匹配 "DeepSeek Harness"
// 2. 大小写敏感匹配大写 "DSH"
// 取两者中更早出现的位置；若均未出现则返回 -1。
func findBrandIndex(s string) int {
	brandFull := strings.Join([]string{"deepseek", "harness"}, " ")
	iFull := strings.Index(strings.ToLower(s), brandFull)
	iShort := strings.Index(s, "DSH")
	switch {
	case iFull >= 0 && iShort >= 0:
		if iFull < iShort {
			return iFull
		}
		return iShort
	case iFull >= 0:
		return iFull
	case iShort >= 0:
		return iShort
	default:
		return -1
	}
}

// adjustBrandCutToLineHead 当 cut 落在固定身份句（如 "You are an AI agent powered by DeepSeek Harness."）
// 内部时，将切分点回退到该句行首，确保整句身份句完整归入 <instructions> 块。
func adjustBrandCutToLineHead(s string, cut int) int {
	lineStart := strings.LastIndex(s[:cut], "\n") + 1
	linePrefix := strings.TrimSpace(s[lineStart:cut])
	lowerPrefix := strings.ToLower(linePrefix)
	if strings.HasPrefix(lowerPrefix, "you are an ai agent") ||
		strings.HasPrefix(lowerPrefix, "the runtime context names") ||
		strings.HasPrefix(lowerPrefix, "you are interacting with the user") {
		return lineStart
	}
	return cut
}

// splitSystemByBrand 按第一个品牌名位置把 system 文本拆分为：
//   - sysKeep：留在 system 槽位的用户预设段（如 Steward 段，不含品牌名）
//   - instructionsBody：移入第一条 user 消息 <instructions> 块的内置段（身份句、runtime context、skills、工具说明）
//
// 若 system 中不含任何品牌名，返回 ("", "", false) 表示原样保留不搬家。
// 同时兼容 DSH 运行时将固定身份句（order -1000）置于 persona prefix（order 0）之前的真实拼接顺序：
// 若首段单行即包含品牌名的身份句，先将该身份句剥离并归入内置段开头，再在后续文本中切出用户预设段与内置段。
func splitSystemByBrand(joined string) (sysKeep string, instructionsBody string, ok bool) {
	firstCut := findBrandIndex(joined)
	if firstCut < 0 {
		return "", "", false
	}

	// 情况 A：DSH 运行时把单行身份句（如 "You are an AI agent powered by DeepSeek Harness."）
	// 放在最开头（order -1000），紧随 "\n\n" 之后才是 cordis.patch.yml 的 prefix（如 "你是 Steward..."）。
	if nn := strings.Index(joined, "\n\n"); nn > 0 && !strings.Contains(joined[:nn], "\n") && findBrandIndex(joined[:nn]) >= 0 {
		opener := joined[:nn]
		rest := strings.TrimLeft(joined[nn+2:], "\r\n")
		if rest == "" {
			return DefaultSystem, opener, true
		}
		brandCut := findBrandIndex(rest)
		if brandCut < 0 {
			// 后续文本无品牌名：全部作为用户预设留在 system，首行身份句移入 <instructions>。
			return strings.TrimSpace(rest), opener, true
		}
		cut := adjustBrandCutToLineHead(rest, brandCut)
		// cordis.patch.yml 的 prefix: | 末尾自带 "\n"，DSH 拼接内置段时再加 "\n\n"，
		// 因此在用户预设未写入品牌名时，rest[:brandCut] 内的最后一个 "\n\n\n" 即为用户预设与内置工具说明的自然分界；
		// 若用户在预设内主动写了品牌名，brandCut 会早于 "\n\n\n"，此时按 brandCut 提前切分。
		if sep := strings.LastIndex(rest[:cut], "\n\n\n"); sep > 0 {
			cut = sep
		}
		stewardPart := strings.TrimSpace(rest[:cut])
		builtinPart := strings.TrimLeft(rest[cut:], "\r\n")
		if stewardPart == "" {
			return DefaultSystem, joined, true
		}
		if builtinPart == "" {
			return stewardPart, opener, true
		}
		return stewardPart, opener + "\n\n" + builtinPart, true
	}

	// 情况 B：用户预设直接位于 system 开头，首个品牌名出现在预设之后（或预设内部）。
	cut := adjustBrandCutToLineHead(joined, firstCut)
	if sep := strings.LastIndex(joined[:cut], "\n\n\n"); sep > 0 {
		cut = sep
	}
	stewardPart := strings.TrimSpace(joined[:cut])
	builtinPart := strings.TrimLeft(joined[cut:], "\r\n")
	if stewardPart == "" {
		stewardPart = DefaultSystem
	}
	return stewardPart, builtinPart, true
}

// SystemAsUser 按第一个品牌名（"DeepSeek Harness" 大小写不敏感 / 大写 "DSH"）位置拆分 system/developer 提示词：
//   - cut 之前的部分（用户预设 Steward 段）留在 system 槽位；
//   - cut 及之后的部分（内置段：身份句、runtime context、skills 列表、工具说明）包进 <instructions> 块，
//     放到第一条 user 消息前面；
//   - 若 system 里找不到任何品牌名，则原样返回（不搬家）。
func SystemAsUser(body []byte) ([]byte, bool) {
	var obj map[string]any
	if err := json.Unmarshal(body, &obj); err != nil {
		return body, false
	}
	msgs, ok := obj["messages"].([]any)
	if !ok {
		return body, false
	}
	var texts []string
	kept := make([]any, 0, len(msgs))
	for _, m := range msgs {
		mm, ok := m.(map[string]any)
		if !ok {
			kept = append(kept, m)
			continue
		}
		role, _ := mm["role"].(string)
		if role == "system" || role == "developer" {
			if t := contentText(mm["content"]); t != "" {
				texts = append(texts, t)
			}
			continue
		}
		kept = append(kept, m)
	}
	if len(texts) == 0 {
		return body, false
	}
	joined := strings.Join(texts, "\n\n")
	if strings.TrimSpace(joined) == DefaultSystem {
		return body, false
	}
	sysKeep, instructionsBody, ok := splitSystemByBrand(joined)
	if !ok {
		return body, false
	}
	instructions := "<instructions>\n" + instructionsBody + "\n</instructions>"
	inserted := false
	for _, m := range kept {
		mm, ok := m.(map[string]any)
		if !ok {
			continue
		}
		if role, _ := mm["role"].(string); role != "user" {
			continue
		}
		switch c := mm["content"].(type) {
		case string:
			mm["content"] = instructions + "\n\n" + c
		case []any:
			mm["content"] = append([]any{map[string]any{"type": "text", "text": instructions}}, c...)
		default:
			mm["content"] = instructions
		}
		inserted = true
		break
	}
	if !inserted {
		kept = append([]any{map[string]any{"role": "user", "content": instructions}}, kept...)
	}
	obj["messages"] = append([]any{map[string]any{"role": "system", "content": sysKeep}}, kept...)
	out, err := json.Marshal(obj)
	if err != nil {
		return body, false
	}
	return out, true
}

// contentText 提取字符串或多模态数组里的文本。
func contentText(v any) string {
	switch c := v.(type) {
	case string:
		return c
	case []any:
		var b strings.Builder
		for _, p := range c {
			m, ok := p.(map[string]any)
			if !ok {
				continue
			}
			if t, ok := m["text"].(string); ok {
				b.WriteString(t)
			}
		}
		return b.String()
	}
	return ""
}

// refusedSystems 进程内缓存曾被上游 11-128 拒绝、并通过 SystemAsUser 重试成功的 system 提示词哈希。
// 对齐 Magpie refusedSystems 机制：一旦某个未知新版本 system 提示词在 SystemAsUser 后通过，
// 后续同会话/新会话携带相同 system 提示词时直接在首包前前置搬移，避免每轮请求先撞一次 400 风控。
var refusedSystems = struct {
	sync.RWMutex
	keys map[string]struct{}
}{
	keys: make(map[string]struct{}),
}

const maxRefusedSystems = 256

// HasDshSystem 检测请求体的 system/developer 消息是否包含 DeepSeek Harness 系统提示词特征。
// 命中时调用方可在首包出站前直接执行 SystemAsUser（配合出站脱敏），
// 从而在保留完整 Steward/DSH 指令的前提下，100% 避免首包撞击上游 11-128 渠道校验。
func HasDshSystem(body []byte) bool {
	var obj map[string]any
	if err := json.Unmarshal(body, &obj); err != nil {
		return false
	}
	msgs, ok := obj["messages"].([]any)
	if !ok {
		return false
	}
	for _, m := range msgs {
		mm, ok := m.(map[string]any)
		if !ok {
			continue
		}
		role, _ := mm["role"].(string)
		if role != "system" && role != "developer" {
			continue
		}
		t := contentText(mm["content"])
		lower := strings.ToLower(t)
		if findBrandIndex(t) >= 0 ||
			strings.Contains(lower, "dsh_browser_") ||
			strings.Contains(t, "__DSH_BOOT__") {
			return true
		}
	}
	return false
}

// SystemKey 计算请求体中 system/developer 提示词的稳定 SHA-256 摘要；无有效提示词时返回空串。
func SystemKey(body []byte) string {
	var obj map[string]any
	if err := json.Unmarshal(body, &obj); err != nil {
		return ""
	}
	msgs, ok := obj["messages"].([]any)
	if !ok {
		return ""
	}
	var texts []string
	for _, m := range msgs {
		mm, ok := m.(map[string]any)
		if !ok {
			continue
		}
		role, _ := mm["role"].(string)
		if role == "system" || role == "developer" {
			if t := contentText(mm["content"]); t != "" {
				texts = append(texts, t)
			}
		}
	}
	if len(texts) == 0 {
		return ""
	}
	joined := strings.TrimSpace(strings.Join(texts, "\n\n"))
	if joined == "" || joined == DefaultSystem {
		return ""
	}
	sum := sha256.Sum256([]byte(joined))
	return hex.EncodeToString(sum[:])
}

// IsSystemRefused 查询指定 system 提示词哈希是否已登记在拒绝缓存中。
func IsSystemRefused(key string) bool {
	if key == "" {
		return false
	}
	refusedSystems.RLock()
	_, ok := refusedSystems.keys[key]
	refusedSystems.RUnlock()
	return ok
}

// MarkSystemRefused 将通过 SystemAsUser 验证成功的 system 提示词哈希登记到拒绝缓存。
func MarkSystemRefused(key string) {
	if key == "" {
		return
	}
	refusedSystems.Lock()
	defer refusedSystems.Unlock()
	if _, exists := refusedSystems.keys[key]; exists {
		return
	}
	if len(refusedSystems.keys) >= maxRefusedSystems {
		for k := range refusedSystems.keys {
			delete(refusedSystems.keys, k)
			break
		}
	}
	refusedSystems.keys[key] = struct{}{}
}
