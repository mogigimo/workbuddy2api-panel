package prompt

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// systemRoles 提取 messages 中所有 role 值，用于断言改写后的角色序列。
func systemRoles(t *testing.T, body []byte) []string {
	t.Helper()
	var obj map[string]any
	if err := json.Unmarshal(body, &obj); err != nil {
		t.Fatalf("unmarshal: %v body=%s", err, body)
	}
	msgs, ok := obj["messages"].([]any)
	if !ok {
		t.Fatalf("messages not []any: %v", obj["messages"])
	}
	out := make([]string, 0, len(msgs))
	for _, m := range msgs {
		mm, ok := m.(map[string]any)
		if !ok {
			t.Fatalf("msg not map: %v", m)
		}
		r, _ := mm["role"].(string)
		out = append(out, r)
	}
	return out
}

func TestRewriteReplacesSystemAndDeveloper(t *testing.T) {
	in := []byte(`{
		"model":"glm-5.2",
		"messages":[
			{"role":"system","content":"被替换的旧提示词"},
			{"role":"developer","content":"开发者指令"},
			{"role":"user","content":"你好"}
		],
		"metadata":{"conversation_id":"c1"}
	}`)
	out := Rewrite(in, "我是自有提示词")
	roles := systemRoles(t, out)
	wantRoles := []string{"system", "user"}
	if len(roles) != len(wantRoles) {
		t.Fatalf("roles=%v want %v", roles, wantRoles)
	}
	for i, r := range roles {
		if r != wantRoles[i] {
			t.Fatalf("roles[%d]=%q want %q (all=%v)", i, r, wantRoles[i], roles)
		}
	}
	// 头部 system 内容恰为自有提示词，旧 system/developer 内容零残留。
	var obj map[string]any
	json.Unmarshal(out, &obj)
	msgs := obj["messages"].([]any)
	first := msgs[0].(map[string]any)
	if first["content"] != "我是自有提示词" {
		t.Errorf("first system content=%v", first["content"])
	}
	if strings.Contains(string(out), "被替换的旧提示词") || strings.Contains(string(out), "开发者指令") {
		t.Errorf("old system/developer content leaked: %s", out)
	}
}

func TestRewriteKeepsUserAssistantToolUntouched(t *testing.T) {
	in := []byte(`{
		"messages":[
			{"role":"user","content":"u-content"},
			{"role":"assistant","content":"a-content"},
			{"role":"tool","tool_call_id":"t1","content":"tool-result"}
		]
	}`)
	out := Rewrite(in, "SYS")
	var obj map[string]any
	json.Unmarshal(out, &obj)
	msgs := obj["messages"].([]any)
	// 预期：system(新) + user + assistant + tool，顺序保留。
	if len(msgs) != 4 {
		t.Fatalf("len=%d", len(msgs))
	}
	roles := systemRoles(t, out)
	want := []string{"system", "user", "assistant", "tool"}
	for i := range want {
		if roles[i] != want[i] {
			t.Fatalf("roles=%v want %v", roles, want)
		}
	}
	// user/assistant/tool 字段逐字不动。
	userMsg := msgs[1].(map[string]any)
	if userMsg["content"] != "u-content" {
		t.Errorf("user content changed: %v", userMsg["content"])
	}
	toolMsg := msgs[3].(map[string]any)
	if toolMsg["tool_call_id"] != "t1" || toolMsg["content"] != "tool-result" {
		t.Errorf("tool changed: %v", toolMsg)
	}
}

func TestRewriteKeepsMetadataAndOtherFields(t *testing.T) {
	in := []byte(`{
		"model":"glm-5.2",
		"stream":true,
		"metadata":{"conversation_id":"c1","user_id":"u9"},
		"messages":[{"role":"user","content":"hi"}]
	}`)
	out := Rewrite(in, "SYS")
	var obj map[string]any
	json.Unmarshal(out, &obj)
	if obj["model"] != "glm-5.2" {
		t.Errorf("model changed: %v", obj["model"])
	}
	if obj["stream"] != true {
		t.Errorf("stream changed: %v", obj["stream"])
	}
	meta, ok := obj["metadata"].(map[string]any)
	if !ok || meta["conversation_id"] != "c1" || meta["user_id"] != "u9" {
		t.Errorf("metadata changed: %v", obj["metadata"])
	}
}

func TestRewriteInjectsSystemWhenAbsent(t *testing.T) {
	in := []byte(`{"messages":[{"role":"user","content":"hi"}]}`)
	out := Rewrite(in, "SYS")
	roles := systemRoles(t, out)
	want := []string{"system", "user"}
	if len(roles) != len(want) {
		t.Fatalf("roles=%v want %v", roles, want)
	}
	for i, r := range roles {
		if r != want[i] {
			t.Fatalf("roles=%v want %v", roles, want)
		}
	}
}

func TestRewriteMultimodalContentUntouched(t *testing.T) {
	// user content 为多模态数组（text + image_url），Rewrite 只动 messages 层级，
	// 不应改动 content 内部结构。
	in := []byte(`{
		"messages":[
			{"role":"system","content":"old"},
			{"role":"user","content":[
				{"type":"text","text":"看图"},
				{"type":"image_url","image_url":{"url":"data:..."}}
			]}
		]
	}`)
	out := Rewrite(in, "SYS")
	var obj map[string]any
	json.Unmarshal(out, &obj)
	msgs := obj["messages"].([]any)
	if len(msgs) != 2 {
		t.Fatalf("len=%d", len(msgs))
	}
	userMsg := msgs[1].(map[string]any)
	arr, ok := userMsg["content"].([]any)
	if !ok || len(arr) != 2 {
		t.Fatalf("multimodal content changed: %v", userMsg["content"])
	}
	textPart := arr[0].(map[string]any)
	if textPart["type"] != "text" || textPart["text"] != "看图" {
		t.Errorf("text part changed: %v", textPart)
	}
}

func TestRewriteInvalidJSONReturnedAsIs(t *testing.T) {
	in := []byte(`{not valid json`)
	out := Rewrite(in, "SYS")
	if string(out) != string(in) {
		t.Errorf("invalid json should return as-is: got %s", out)
	}
}

func TestRewriteEmptyBodyReturnedAsIs(t *testing.T) {
	out := Rewrite([]byte{}, "SYS")
	if len(out) != 0 {
		t.Errorf("empty body should return as-is: got %s", out)
	}
}

func TestRewriteEmptyPromptReturnedAsIs(t *testing.T) {
	in := []byte(`{"messages":[{"role":"system","content":"old"}]}`)
	out := Rewrite(in, "")
	// systemPrompt 空 → 不改写，原样返回。
	if string(out) != string(in) {
		t.Errorf("empty prompt should return as-is: got %s", out)
	}
}

func TestLoadDefaultWhenFileEmpty(t *testing.T) {
	got, err := Load("custom", "")
	if err != nil {
		t.Fatal(err)
	}
	if got != defaultPrompt {
		t.Errorf("Load() returned non-default prompt (len=%d vs %d)", len(got), len(defaultPrompt))
	}
	if len(got) == 0 {
		t.Error("default prompt is empty")
	}
}

func TestLoadFileOverride(t *testing.T) {
	dir := t.TempDir()
	fp := filepath.Join(dir, "my.md")
	want := "这是我的自定义人格入口。"
	os.WriteFile(fp, []byte(want), 0o600)
	got, err := Load("custom", fp)
	if err != nil {
		t.Fatal(err)
	}
	if got != want {
		t.Errorf("Load()=%q want %q", got, want)
	}
}

func TestLoadFileMissingFailsFast(t *testing.T) {
	if _, err := Load("custom", "/nonexistent/promp.md"); err == nil {
		t.Fatal("missing file should return error (fail fast)")
	}
}

func TestSystemAsUserSplitsByFirstBrandName(t *testing.T) {
	// 1. 真实 DSH 0.2.2-rc.1 结构：首行身份句 + Steward 预设（末尾 \n\n\n）+ 内置工具/运行时段
	stewardPreset := "你是 Steward，保守、可核查的执行助理。用户是代码小白。\n\n【授权】\n只读操作直接做。\n用户最新修改的自定义条款：测试动态跟随。"
	rawSys := "You are an AI agent powered by DeepSeek Harness.\n\n" +
		stewardPreset + "\n\n\n" +
		"AgentTeams (Agent Teams) provides multi-agent team collaboration.\n\n" +
		"Use dsh_browser_* tools to operate the built-in browser.\n\n" +
		"The runtime context names the DeepSeek Harness implementation checkout. Use this checkout only to inspect or extend DSH itself."

	reqObj := map[string]any{
		"model": "deepseek-reasoner",
		"messages": []any{
			map[string]any{
				"role": "system",
				"content": []any{
					map[string]any{"type": "text", "text": rawSys},
				},
			},
			map[string]any{
				"role": "user",
				"content": []any{
					map[string]any{"type": "text", "text": "你好，请问我的预设是什么？"},
				},
			},
		},
	}
	inBytes, _ := json.Marshal(reqObj)
	outBytes, moved := SystemAsUser(inBytes)
	if !moved {
		t.Fatal("expected SystemAsUser to return moved=true")
	}

	var got map[string]any
	if err := json.Unmarshal(outBytes, &got); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	msgs := got["messages"].([]any)
	sysMsg := msgs[0].(map[string]any)
	sysContent, _ := sysMsg["content"].(string)
	if !strings.HasPrefix(sysContent, "你是 Steward") {
		t.Fatalf("expected outbound system to start with '你是 Steward', got: %q", sysContent)
	}
	if !strings.Contains(sysContent, "用户最新修改的自定义条款：测试动态跟随。") {
		t.Fatalf("expected outbound system to contain updated preset content, got: %q", sysContent)
	}
	if strings.Contains(strings.ToLower(sysContent), "deepseek harness") || strings.Contains(sysContent, "DSH") || strings.Contains(sysContent, "dsh_browser_") {
		t.Fatalf("outbound system leaked built-in DSH content: %q", sysContent)
	}

	userMsg := msgs[1].(map[string]any)
	userParts := userMsg["content"].([]any)
	instrText := userParts[0].(map[string]any)["text"].(string)
	if !strings.HasPrefix(instrText, "<instructions>\n") || !strings.HasSuffix(instrText, "\n</instructions>") {
		t.Fatalf("expected first user part to be <instructions> block, got: %q", instrText)
	}
	if !strings.Contains(instrText, "Use dsh_browser_* tools") || !strings.Contains(instrText, "implementation checkout") {
		t.Fatalf("expected <instructions> to retain built-in tool and runtime instructions, got: %q", instrText)
	}
	origUserText := userParts[1].(map[string]any)["text"].(string)
	if origUserText != "你好，请问我的预设是什么？" {
		t.Fatalf("expected ordinary user text untouched, got: %q", origUserText)
	}
}

func TestSystemAsUserDirectPrefixAndNoBrandPassthrough(t *testing.T) {
	// 2. 直接以 Steward 开头、后跟品牌名（测试 "DSH" 比 "DeepSeek Harness" 更早出现时取更早位置）
	inWithDSHFirst := []byte(`{
		"messages":[
			{"role":"system","content":"你是 Steward，纯中文预设。\n\nInspect or extend DSH itself and DeepSeek Harness."},
			{"role":"user","content":"测试消息"}
		]
	}`)
	out, moved := SystemAsUser(inWithDSHFirst)
	if !moved {
		t.Fatal("expected moved=true when brand name is present")
	}
	var obj map[string]any
	_ = json.Unmarshal(out, &obj)
	msgs := obj["messages"].([]any)
	sysContent := msgs[0].(map[string]any)["content"].(string)
	if sysContent != "你是 Steward，纯中文预设。\n\nInspect or extend" {
		t.Fatalf("unexpected split before 'DSH': got system=%q", sysContent)
	}
	userContent := msgs[1].(map[string]any)["content"].(string)
	if !strings.Contains(userContent, "<instructions>\nDSH itself and DeepSeek Harness.\n</instructions>") {
		t.Fatalf("expected cut from 'DSH' in <instructions>, got: %q", userContent)
	}

	// 3. 不含任何品牌名的普通 system → 原样返回，不搬家
	inNoBrand := []byte(`{"messages":[{"role":"system","content":"你是普通助手，没有任何品牌词。"},{"role":"user","content":"你好"}]}`)
	outNoBrand, movedNoBrand := SystemAsUser(inNoBrand)
	if movedNoBrand {
		t.Fatal("expected moved=false when system has no brand name")
	}
	if string(outNoBrand) != string(inNoBrand) {
		t.Fatalf("expected body unchanged when moved=false, got: %s", outNoBrand)
	}
}
