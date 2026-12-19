declare module 'xzwasm' {
  export class XzReadableStream extends ReadableStream<Uint8Array<ArrayBuffer>> {
    constructor(compressed: ReadableStream<Uint8Array>)
  }
}
