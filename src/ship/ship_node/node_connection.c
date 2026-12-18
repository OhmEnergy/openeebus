/*
 * Copyright 2025 NIBE AB
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
/**
 * @file
 * @brief Node Connection implementation
 */

#include "node_connection.h"
#include "node_connection_internal.h"
#include "ship_node_config.h"

#include "src/common/eebus_malloc.h"
#include "src/common/eebus_timer/eebus_timer.h"
#include "src/common/string_util.h"
#include "src/ship/api/info_provider_interface.h"
#include "src/ship/ship_connection/ship_connection.h"

static void Destruct(NodeConnectionObject* self);
static const char* GetSki(const NodeConnectionObject* self);
static struct ShipNode* GetOwner(const NodeConnectionObject* self);
static bool IsAttemptRunning(const NodeConnectionObject* self);
static bool OwnsConnection(const NodeConnectionObject* self, const ShipConnectionObject* sc);
static ShipConnectionObject* ReleaseShipConnection(NodeConnectionObject* self);
static uint32_t OnConnectionClosed(NodeConnectionObject* self);
static void StopRetryTimer(NodeConnectionObject* self);
static void ScheduleRetry(NodeConnectionObject* self, uint32_t delay_ms);
static bool OnHandshakeComplete(NodeConnectionObject* self);
static EebusError ClientConnect(NodeConnectionObject* self, WebsocketCreatorObject* wsc, const char* ship_id);
static EebusError ServerConnect(NodeConnectionObject* self, WebsocketCreatorObject* wsc, const char* ship_id);
static bool SupersedeConnection(NodeConnectionObject* self);
static ShipConnectionObject* ReleaseSupersededConnection(NodeConnectionObject* self);
static void RestoreSupersededConnection(NodeConnectionObject* self);
static void SwapSupersededConnection(NodeConnectionObject* self);

static const NodeConnectionInterface node_connection_methods = {
    .destruct                = Destruct,
    .get_ski                 = GetSki,
    .get_owner               = GetOwner,
    .is_attempt_running      = IsAttemptRunning,
    .owns_connection         = OwnsConnection,
    .release_ship_connection = ReleaseShipConnection,
    .on_connection_closed    = OnConnectionClosed,
    .stop_retry_timer        = StopRetryTimer,
    .schedule_retry          = ScheduleRetry,
    .on_handshake_complete   = OnHandshakeComplete,
    .client_connect          = ClientConnect,
    .server_connect          = ServerConnect,

    .supersede_connection          = SupersedeConnection,
    .release_superseded_connection = ReleaseSupersededConnection,
    .restore_superseded_connection = RestoreSupersededConnection,
    .swap_superseded_connection    = SwapSupersededConnection,
};

static EebusError
NodeConnectionConstruct(NodeConnection* nc, const char* ski, struct ShipNode* owner, NodeConnectionRetryFn retry_fn);
static uint32_t RetryDelayMs(int attempt_cnt);

static void ForgetDial(NodeConnection* nc, const ShipConnectionObject* sc) {
  if ((sc != NULL) && (nc->dialed_connection == sc)) {
    nc->dialed_connection = NULL;
    nc->dial_in_flight    = false;
  }
}

EebusError
NodeConnectionConstruct(NodeConnection* nc, const char* ski, struct ShipNode* owner, NodeConnectionRetryFn retry_fn) {
  // Override "virtual function table"
  NODE_CONNECTION_INTERFACE(nc) = &node_connection_methods;

  nc->ski                  = NULL;
  nc->ship_id              = NULL;
  nc->connection           = NULL;
  nc->pending_approval_id  = 0;
  nc->attempt_cnt          = 0;
  nc->is_attempt_running   = false;
  nc->handshake_complete   = false;
  nc->is_trusted           = false;
  nc->provisional          = false;
  nc->trusted_by_pairing   = false;
  nc->expected_fingerprint = NULL;
  nc->peer_fingerprint     = NULL;
  nc->service_details      = NULL;
  nc->owner                = owner;
  nc->retry_timer          = NULL;

  nc->superseded                    = NULL;
  nc->dialed_connection             = NULL;
  nc->dial_in_flight                = false;
  nc->incoming_double_pending       = false;
  nc->dial_deferred                 = false;
  nc->redial_grace                  = false;
  nc->superseded_handshake_complete = false;
  nc->device_writer                 = NULL;

  if (retry_fn == NULL) {
    return kEebusErrorInputArgumentNull;
  }

  nc->ski = StringCopy(ski);
  if ((ski != NULL) && (nc->ski == NULL)) {
    return kEebusErrorMemoryAllocate;
  }

  nc->retry_timer = EebusTimerCreate(retry_fn, NODE_CONNECTION_OBJECT(nc));
  if (nc->retry_timer == NULL) {
    return kEebusErrorInit;
  }

  return kEebusErrorOk;
}

NodeConnectionObject* NodeConnectionCreate(const char* ski, struct ShipNode* owner, NodeConnectionRetryFn retry_fn) {
  NodeConnection* const nc = (NodeConnection*)EEBUS_MALLOC(sizeof(NodeConnection));
  if (nc == NULL) {
    return NULL;
  }

  if (NodeConnectionConstruct(nc, ski, owner, retry_fn) != kEebusErrorOk) {
    NodeConnectionDelete(NODE_CONNECTION_OBJECT(nc));
    return NULL;
  }

  return NODE_CONNECTION_OBJECT(nc);
}

void Destruct(NodeConnectionObject* self) {
  NodeConnection* const nc = NODE_CONNECTION(self);

  if (nc->retry_timer != NULL) {
    EEBUS_TIMER_STOP(nc->retry_timer);
    EebusTimerDelete(nc->retry_timer);
    nc->retry_timer = NULL;
  }

  StringDelete((char*)nc->ski);
  StringDelete(nc->ship_id);
  StringDelete(nc->expected_fingerprint);
  StringDelete(nc->peer_fingerprint);
}

const char* GetSki(const NodeConnectionObject* self) {
  return NODE_CONNECTION(self)->ski;
}

struct ShipNode* GetOwner(const NodeConnectionObject* self) {
  return NODE_CONNECTION(self)->owner;
}

bool IsAttemptRunning(const NodeConnectionObject* self) {
  return NODE_CONNECTION(self)->is_attempt_running;
}

bool OwnsConnection(const NodeConnectionObject* self, const ShipConnectionObject* sc) {
  const NodeConnection* const nc = NODE_CONNECTION(self);
  return (sc != NULL) && ((nc->connection == sc) || (nc->superseded == sc));
}

ShipConnectionObject* ReleaseShipConnection(NodeConnectionObject* self) {
  NodeConnection* const nc = NODE_CONNECTION(self);

  ShipConnectionObject* sc = nc->connection;
  ForgetDial(nc, sc);

  nc->connection          = NULL;
  nc->pending_approval_id = 0;

  return sc;
}

static uint32_t RetryDelayMs(int attempt_cnt) {
  static const uint32_t kMaxDelayMs = SHIP_NODE_RETRY_MAX_DELAY_MS;
  static const uint32_t kFactor     = SHIP_NODE_RETRY_DELAY_FACTOR;

  if (attempt_cnt <= 1) {
    return (SHIP_NODE_RETRY_FIRST_DELAY_MS < kMaxDelayMs) ? SHIP_NODE_RETRY_FIRST_DELAY_MS : kMaxDelayMs;
  }

  uint32_t delay_ms = (SHIP_NODE_RETRY_INITIAL_DELAY_MS < kMaxDelayMs) ? SHIP_NODE_RETRY_INITIAL_DELAY_MS : kMaxDelayMs;
  for (int i = 2; (i < attempt_cnt) && (kFactor > 1) && (delay_ms < kMaxDelayMs); ++i) {
    delay_ms = (delay_ms > (kMaxDelayMs / kFactor)) ? kMaxDelayMs : (delay_ms * kFactor);
  }

  return delay_ms;
}

// Returns the delay before the peer is dialled again. A connection that reached
// data exchange, whichever side dialled it, leaves the peer a redial grace first.
uint32_t OnConnectionClosed(NodeConnectionObject* self) {
  NodeConnection* const nc = NODE_CONNECTION(self);

  static const uint32_t kRedialGraceMs = SHIP_NODE_PEER_REDIAL_GRACE_MS;

  const bool grace = (kRedialGraceMs > 0) && (nc->connection != NULL) && nc->handshake_complete;

  ForgetDial(nc, nc->connection);

  nc->connection          = NULL;
  nc->pending_approval_id = 0;
  nc->is_attempt_running  = false;
  nc->handshake_complete  = false;
  StringDelete(nc->peer_fingerprint);
  nc->peer_fingerprint = NULL;

  nc->attempt_cnt++;

  const uint32_t delay_ms = RetryDelayMs(nc->attempt_cnt);
  if (!grace) {
    return delay_ms;
  }

  nc->redial_grace = true;
  return (delay_ms > kRedialGraceMs) ? delay_ms : kRedialGraceMs;
}

void StopRetryTimer(NodeConnectionObject* self) {
  const NodeConnection* const nc = NODE_CONNECTION(self);

  if (nc->retry_timer != NULL) {
    EEBUS_TIMER_STOP(nc->retry_timer);
  }
}

void ScheduleRetry(NodeConnectionObject* self, uint32_t delay_ms) {
  const NodeConnection* const nc = NODE_CONNECTION(self);

  if (nc->retry_timer == NULL) {
    return;
  }

  EEBUS_TIMER_STOP(nc->retry_timer);
  EEBUS_TIMER_START(nc->retry_timer, delay_ms, false);
}

bool OnHandshakeComplete(NodeConnectionObject* self) {
  NodeConnection* const nc = NODE_CONNECTION(self);

  if (nc->handshake_complete) {
    return false;
  }

  nc->handshake_complete = true;
  nc->attempt_cnt        = 0;
  nc->redial_grace       = false;

  return true;
}

EebusError ClientConnect(NodeConnectionObject* self, WebsocketCreatorObject* wsc, const char* ship_id) {
  NodeConnection* const nc = NODE_CONNECTION(self);

  if (wsc == NULL) {
    return kEebusErrorInputArgumentNull;
  }

  if (nc->is_attempt_running) {
    return kEebusErrorCommunicationBusy;
  }

  nc->pending_approval_id = 0;
  nc->connection = ShipConnectionCreate(INFO_PROVIDER_OBJECT(nc->owner), kShipRoleClient, ship_id, nc->ski, "");
  if (nc->connection == NULL) {
    return kEebusErrorMemoryAllocate;
  }

  const EebusError start_err = SHIP_CONNECTION_START(nc->connection, wsc);
  if (start_err == kEebusErrorOk) {
    nc->is_attempt_running = true;
    nc->dialed_connection  = nc->connection;
    nc->dial_in_flight     = true;
    return kEebusErrorOk;
  }

  ShipConnectionDelete(nc->connection);
  nc->connection = NULL;
  return start_err;
}

EebusError ServerConnect(NodeConnectionObject* self, WebsocketCreatorObject* wsc, const char* ship_id) {
  NodeConnection* const nc = NODE_CONNECTION(self);

  nc->pending_approval_id = 0;
  nc->connection = ShipConnectionCreate(INFO_PROVIDER_OBJECT(nc->owner), kShipRoleServer, ship_id, nc->ski, "");
  if (nc->connection == NULL) {
    return kEebusErrorMemoryAllocate;
  }

  nc->is_attempt_running = true;
  SHIP_CONNECTION_START(nc->connection, wsc);
  return kEebusErrorOk;
}

bool SupersedeConnection(NodeConnectionObject* self) {
  NodeConnection* const nc = NODE_CONNECTION(self);

  if ((nc->connection == NULL) || (nc->superseded != NULL)) {
    return false;
  }

  nc->superseded                    = nc->connection;
  nc->superseded_handshake_complete = nc->handshake_complete;
  nc->connection                    = NULL;
  nc->pending_approval_id           = 0;
  nc->is_attempt_running            = false;
  nc->handshake_complete            = false;
  return true;
}

ShipConnectionObject* ReleaseSupersededConnection(NodeConnectionObject* self) {
  NodeConnection* const nc = NODE_CONNECTION(self);

  ShipConnectionObject* const sc = nc->superseded;
  ForgetDial(nc, sc);

  nc->superseded                    = NULL;
  nc->superseded_handshake_complete = false;
  nc->incoming_double_pending       = false;
  return sc;
}

void RestoreSupersededConnection(NodeConnectionObject* self) {
  NodeConnection* const nc = NODE_CONNECTION(self);

  ForgetDial(nc, nc->connection);

  nc->connection                    = nc->superseded;
  nc->handshake_complete            = nc->superseded_handshake_complete;
  nc->superseded                    = NULL;
  nc->superseded_handshake_complete = false;
  nc->incoming_double_pending       = false;
  nc->pending_approval_id           = 0;
  nc->is_attempt_running            = (nc->connection != NULL);
}

void SwapSupersededConnection(NodeConnectionObject* self) {
  NodeConnection* const nc = NODE_CONNECTION(self);

  if ((nc->connection == NULL) || (nc->superseded == NULL)) {
    return;
  }

  ShipConnectionObject* const sc = nc->connection;
  const bool complete            = nc->handshake_complete;

  nc->connection                    = nc->superseded;
  nc->handshake_complete            = nc->superseded_handshake_complete;
  nc->superseded                    = sc;
  nc->superseded_handshake_complete = complete;
  nc->incoming_double_pending       = false;
  nc->pending_approval_id           = 0;
}
