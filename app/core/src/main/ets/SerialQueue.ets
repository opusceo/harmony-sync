// Runs async operations one after another. The identity and peer stores read, decide and write; two overlapping calls would
// both read EMPTY and the second write would silently replace the first. Every mutating call goes through one queue.
export class SerialQueue {
  private tail: Promise<void> = Promise.resolve();

  run<T>(op: () => Promise<T>): Promise<T> {
    const result: Promise<T> = this.tail.then(op);
    this.tail = result.then((): void => {}, (): void => {});   // a failure of one operation does not stop the queue
    return result;
  }
}
