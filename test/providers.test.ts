import { describe, it, expect } from "vitest";
import { toAnthropicTools, toOpenAITools } from "@cloy-sdk-src/providers";

const skills = [
  { name: "waf bypass!", description: "Bypass WAFs", subagent: "recon" },
  { name: "x", frontmatter: { description: "from frontmatter" } },
  { name: "" },
];

describe("provider adapters (Python parity)", () => {
  it("builds Anthropic tools with sanitized prefixed names", () => {
    const t = toAnthropicTools(skills, { persona: "pentester" });
    expect(t[0].name).toBe("cloy_pentester_waf_bypass");
    expect(t[0].description).toBe("Bypass WAFs (sub-agent: recon)");
    expect(t[0].input_schema.required).toEqual(["task"]);
    expect(t[1].description).toBe("from frontmatter");
    expect(t[2].name).toBe("cloy_pentester_skill");
    expect(t[2].description).toBe("Cloy pentester skill: skill");
  });

  it("builds OpenAI function tools", () => {
    const t = toOpenAITools(skills.slice(0, 1), { persona: "pentester", namePrefix: "" });
    expect(t[0].type).toBe("function");
    expect(t[0].function.name).toBe("pentester_waf_bypass");
    expect(t[0].function.parameters.required).toEqual(["task"]);
  });

  it("caps names at 64 chars", () => {
    const t = toAnthropicTools([{ name: "a".repeat(100) }]);
    expect(t[0].name.length).toBeLessThanOrEqual(64);
  });
});
