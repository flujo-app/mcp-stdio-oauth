/** Internal cancellation helper: does not expose provider errors or state. */
export async function abortable<T>(
  operation: Promise<T>,
  signal: AbortSignal,
): Promise<T> {
  if (signal.aborted) {
    void operation.catch(() => {});
    throw new Error("OAuth request cancelled.");
  }
  let rejectAbort!: (error: Error) => void;
  const pending = new Promise<never>((_resolve, reject) => {
    rejectAbort = reject;
  });
  const onAbort = () =>
    rejectAbort(new Error("OAuth request cancelled or timed out."));
  signal.addEventListener("abort", onAbort, { once: true });
  try {
    return await Promise.race([operation, pending]);
  } finally {
    signal.removeEventListener("abort", onAbort);
  }
}
