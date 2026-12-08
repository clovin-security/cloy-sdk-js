/**
 * Provider tool adapters: cloy skills to framework-native tool schemas.
 * Port of `cloy-sdk-python/cloy/providers.py`; pure functions, no network.
 */

type Json = Record<string, unknown>;
export type SkillLike = Json;

const MAX_TOOL_NAME = 64;

export interface ProviderAdapterOptions {
  persona?: string;
  namePrefix?: string;
}

function field(skill: SkillLike, ...names: string[]): unknown {
  const fm = skill.frontmatter && typeof skill.frontmatter === "object" ? (skill.frontmatter as Json) : undefined;
  for (const n of names) {
    if (skill[n] !== undefined && skill[n] !== null) return skill[n];
    if (fm && fm[n] !== undefined && fm[n] !== null) return fm[n];
  }
  return undefined;
}

function sanitize(raw: unknown): string {
  const cleaned = String(raw ?? "")
    .trim()
    .replace(/[^A-Za-z0-9_-]+/g, "_")
    .replace(/^_+|_+$/g, "");
  return cleaned ? cleaned.slice(0, MAX_TOOL_NAME) : "skill";
}

function toolName(skill: SkillLike, persona: string | undefined, prefix: string): string {
  const parts: string[] = [];
  if (prefix) parts.push(sanitize(prefix));
  if (persona) parts.push(sanitize(persona));
  parts.push(sanitize(field(skill, "name") || "skill"));
  return parts.filter(Boolean).join("_").slice(0, MAX_TOOL_NAME);
}

function description(skill: SkillLike, persona: string | undefined): string {
  let d = String(field(skill, "description") ?? "").trim();
  const name = String(field(skill, "name") || "skill");
  if (!d) d = `Cloy ${persona ? persona + " " : ""}skill: ${name}`;
  const sub = String(field(skill, "subagent") ?? "").trim();
  return sub ? `${d} (sub-agent: ${sub})` : d;
}

function runInputSchema(): Json {
  return {
    type: "object",
    properties: {
      task: {
        type: "string",
        description: "Instruction to hand to the cloy agent run that invokes this skill.",
      },
      target: {
        type: "string",
        description: "Optional target for the skill run (URL, host, repo, or application identifier).",
      },
      parameters: {
        type: "object",
        description: "Optional extra cloy run parameters.",
        additionalProperties: true,
      },
    },
    required: ["task"],
  };
}

function spec(skill: SkillLike, o: ProviderAdapterOptions) {
  return {
    name: toolName(skill, o.persona, o.namePrefix ?? "cloy"),
    description: description(skill, o.persona),
    input_schema: runInputSchema(),
  };
}

export function toAnthropicTools(skills: Iterable<SkillLike>, options: ProviderAdapterOptions = {}) {
  return Array.from(skills, (s) => spec(s, options));
}

export function toOpenAITools(skills: Iterable<SkillLike>, options: ProviderAdapterOptions = {}) {
  return Array.from(skills, (s) => {
    const t = spec(s, options);
    return {
      type: "function" as const,
      function: { name: t.name, description: t.description, parameters: t.input_schema },
    };
  });
}
