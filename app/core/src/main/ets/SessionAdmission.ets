// Refusal before work starts; native acquisition failures keep their original type.
export class SessionRejectedError extends Error {
  readonly cause:Error|undefined;
  constructor(message:string,cause?:Error){super(message);this.cause=cause;}
}
export class LeaseUncertainError extends Error {
  readonly cause:Error; readonly closeError:Error;
  constructor(cause:Error,closeError:Error){super('lifecycle lock close uncertain');this.cause=cause;this.closeError=closeError;}
}
export class LeaseReleaseError extends Error {
  readonly cause:Error;
  constructor(cause:Error){super('lifecycle release uncertain');this.cause=cause;}
}
