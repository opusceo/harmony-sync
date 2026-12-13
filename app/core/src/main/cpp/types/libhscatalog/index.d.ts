declare module 'libhscatalog.so' {
  /**
   * A SQL value. Numbers must be finite; integers beyond the JS safe range must use the
   * {int64: "<decimal>"} form (exact, lossless). Uint8Array binds as BLOB.
   * Integer results outside the safe range come back as {int64: "<decimal>"}.
   */
  export type SqlValue = null | number | string | Uint8Array | Int64Value;

  export interface Int64Value {
    int64: string;
  }

  /** The single reply shape of asyncOp; fields are present per operation. */
  export interface AsyncReply {
    changes?: number;
    columns?: string[];
    rows?: SqlValue[][];
    closed?: boolean;
    value?: number;
    version?: string;
    sourceId?: string;
  }

  export function version(): string;
  export function sourceId(): string;
  export function create(): number;
  /**
   * Runs one catalog operation on the native pool thread (serialized per connection) and
   * resolves with its result. Rejects with an Error whose message is a stable code.
   * op: "open" | "close" | "begin" | "commit" | "rollback" | "exec" | "query" | "foreignKeys".
   * For open, arg is the database path; for exec/query, arg is the SQL text.
   * token guards exec/query/commit/rollback against stale transaction handles.
   */
  export function asyncOp(id: number, op: string, token: number, arg: string, params: SqlValue[]): Promise<AsyncReply>;
}
