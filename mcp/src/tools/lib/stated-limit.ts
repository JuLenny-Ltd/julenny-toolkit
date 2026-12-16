// A function input can carry a stated value limit (statedValueLimit, an unsigned field of the
// function definition). It is said to the user in advance, before they choose the file. Nothing
// reads or counts the data against it, and nothing about the data is reported.

/** The input's stated value limit, or null when it has none (or the value is not a positive integer). */
export function statedValueLimit(input: unknown): number | null {
  const v = input && typeof input === 'object' ? (input as Record<string, unknown>).statedValueLimit : undefined;
  return typeof v === 'number' && Number.isSafeInteger(v) && v > 0 ? v : null;
}

/** The sentence the user is told, the same in the scripts and the app. */
export function statedLimitSentence(limit: number): string {
  return `This function is limited to ${limit} values per side.`;
}
