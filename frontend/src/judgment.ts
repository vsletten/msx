import type { Health, JudgmentBackend } from "./types";

export type ModelBackend = Exclude<JudgmentBackend, "rules">;

const providers: Record<ModelBackend, string> = {
  typesafe: "TypeSafe",
  ollama: "Ollama",
  anthropic: "Anthropic",
};

/** Every model backend, in the order labels list them. */
export const modelBackends = Object.keys(providers) as ModelBackend[];

/** A backend's label: its provider and the model /api/status says the server is configured with. */
export function backendLabel(backend: ModelBackend, models: Health["judgment_models"] | null | undefined): string {
  const model = models?.[backend];
  return model ? `${providers[backend]} · ${model}` : providers[backend];
}
