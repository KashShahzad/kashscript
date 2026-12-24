/**
 * What a stranger's value is called in a refusal (KS-W1). JSON holds values JavaScript cannot write as text, such as
 * `{"toString":1}` or a list nested without end, and `String()` of one throws where the wallet meant to refuse it. So
 * only what is plainly a text or a number is said as it is, and no longer than a person or a log can use.
 */
export function said(value: unknown): string {
  if (typeof value === "string") return value.length > 200 ? `${value.slice(0, 200)}…` : value;
  if (typeof value === "object" && value !== null) return Array.isArray(value) ? "a list, and no text" : "an object, and no text";
  return String(value);
}
