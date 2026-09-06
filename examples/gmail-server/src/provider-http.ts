/** Provider-only HTTP boundary. URLs are selected by the server, never by MCP inputs. */
export async function abortable<T>(
  operation: Promise<T>,
  signal: AbortSignal,
): Promise<T> {
  if (signal.aborted) {
    void operation.catch(() => {});
    throw new Error("Provider request cancelled.");
  }
  let rejectAbort!: (reason: Error) => void;
  const aborted = new Promise<never>((_resolve, reject) => {
    rejectAbort = reject;
  });
  const onAbort = () =>
    rejectAbort(new Error("Provider request cancelled or timed out."));
  signal.addEventListener("abort", onAbort, { once: true });
  try {
    return await Promise.race([operation, aborted]);
  } finally {
    signal.removeEventListener("abort", onAbort);
  }
}

export async function fetchProviderJson(
  url: string,
  init: RequestInit,
  options: { signal?: AbortSignal; timeoutMs?: number; maxBytes?: number } = {},
): Promise<{ response: Response; payload: unknown }> {
  const timeoutMs = options.timeoutMs ?? 30_000;
  const maxBytes = options.maxBytes ?? 64 * 1024;
  if (
    !Number.isSafeInteger(timeoutMs) ||
    timeoutMs < 1 ||
    timeoutMs > 120_000 ||
    !Number.isSafeInteger(maxBytes) ||
    maxBytes < 1 ||
    maxBytes > 8 * 1024 * 1024
  ) {
    throw new TypeError("Invalid provider request limits.");
  }
  const controller = new AbortController();
  const signal = options.signal
    ? AbortSignal.any([options.signal, controller.signal])
    : controller.signal;
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  let reader: ReadableStreamDefaultReader<Uint8Array> | undefined;
  try {
    signal.throwIfAborted();
    const pendingResponse = fetch(url, {
      ...init,
      redirect: "error",
      credentials: "omit",
      signal,
      headers: {
        ...Object.fromEntries(new Headers(init.headers)),
        accept: "application/json",
      },
    });
    // Cancel even an injected adapter's late response after the outer deadline.
    void pendingResponse.then(
      (response) => {
        if (signal.aborted) void response.body?.cancel().catch(() => {});
      },
      () => {},
    );
    const response = await abortable(pendingResponse, signal);
    const type = response.headers
      .get("content-type")
      ?.split(";")[0]
      ?.trim()
      .toLowerCase();
    const length = response.headers.get("content-length");
    if (
      type !== "application/json" ||
      (length !== null && (!/^\d+$/u.test(length) || Number(length) > maxBytes))
    ) {
      void response.body?.cancel().catch(() => {});
      throw new Error("Invalid provider JSON response.");
    }
    if (!response.body) throw new Error("Empty provider response.");
    reader = response.body.getReader();
    const chunks: Uint8Array[] = [];
    let bytes = 0;
    while (true) {
      const chunk = await abortable(reader.read(), signal);
      if (chunk.done) break;
      bytes += chunk.value.byteLength;
      if (bytes > maxBytes)
        throw new Error("Provider response exceeded its limit.");
      chunks.push(chunk.value);
    }
    signal.throwIfAborted();
    const payload: unknown = JSON.parse(
      new TextDecoder("utf-8", { fatal: true }).decode(Buffer.concat(chunks)),
    );
    return { response, payload };
  } catch {
    throw new Error(
      "Provider request failed, was cancelled, or exceeded its limits.",
    );
  } finally {
    clearTimeout(timer);
    if (reader) void reader.cancel().catch(() => {});
    controller.abort();
  }
}
