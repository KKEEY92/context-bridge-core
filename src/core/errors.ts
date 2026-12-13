/**
 * Typed protocol error carrying a stable machine-readable error code.
 */
export class BridgeError extends Error {
  constructor(public readonly code: string, message?: string) {
    super(message ?? code);
    this.name = 'BridgeError';
  }
}

/**
 * Fail-closed helper that throws a BridgeError with a deterministic code.
 */
export function reject(code: string, message?: string): never {
  throw new BridgeError(code, message);
}
