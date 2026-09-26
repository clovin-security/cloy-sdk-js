/**
 * Gateway module barrel export — CLOY JS SDK.
 *
 * @module gateway
 */

export { ClientGateway, GatewayApiError, enrichClientEvent } from './clientGateway';
export type {
  PolicyBundle,
  RegisterResponse,
  ClientEvent,
  UploadEventsResponse,
  HeartbeatResponse,
  ClientGatewayOptions,
} from './clientGateway';

export { default } from './clientGateway';
