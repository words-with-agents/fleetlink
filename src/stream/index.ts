// fleetlink/stream: the event log with replay, the machine endpoint (HTTP API, WebSocket, requests)
// and, from src/client/, the reconnecting device connection. Zero dependencies: on Node the
// endpoint speaks RFC 6455 over `node:http` upgrades itself; elsewhere the host hands it a socket.
// Only `listen` loads `node:http`, through a dynamic import, so browsers can import this entry.
export {
  browserWakeups,
  connect,
  type BackoffOptions,
  type Connection,
  type ConnectionState,
  type ConnectionStatus,
  type ConnectOptions,
  type RequestOptions,
  type StreamCursor,
  type StreamMessage,
  type SubscribeOptions,
  type WakeupSource,
} from "../client/index.ts";
export {
  BUILT_IN_METHODS,
  CLOSE_CODES,
  encodeFrame,
  type EventFrame,
  type Frame,
  type GapFrame,
  type HelloFrame,
  isFrame,
  parseFrame,
  type PingFrame,
  type PongFrame,
  type RequestFrame,
  type ResponseFrame,
  type SnapshotFrame,
  type StreamFrame,
  type SubscribeParams,
  type SubscribeResult,
} from "../shared/frames.ts";
export type { WebSocketConstructor, WebSocketLike } from "../shared/socket.ts";
export type { Exposure } from "../shared/wire.ts";
export {
  createEventLog,
  type EventLog,
  type EventLogOptions,
  type LoggedEvent,
  type ReadResult,
} from "./log.ts";
export { createMachineEndpoint } from "./endpoint.ts";
export type {
  Action,
  Handler,
  Handlers,
  ListenOptions,
  MachineEndpoint,
  MachineEndpointOptions,
  MachineListener,
  RequestContext,
  ScopesFor,
  ServeOptions,
  Snapshot,
  SnapshotSource,
} from "./types.ts";
