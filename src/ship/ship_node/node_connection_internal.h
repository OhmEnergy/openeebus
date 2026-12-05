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
#ifndef SRC_SHIP_SHIP_NODE_NODE_CONNECTION_INTERNAL_H_
#define SRC_SHIP_SHIP_NODE_NODE_CONNECTION_INTERNAL_H_

#include <stdbool.h>
#include <stdint.h>

#include "src/common/api/eebus_timer_interface.h"
#include "src/common/service_details.h"
#include "src/ship/api/node_connection_interface.h"

#ifdef __cplusplus
extern "C" {
#endif  // __cplusplus

typedef struct NodeConnection NodeConnection;

struct NodeConnection {
  /** Implements the Node Connection Interface */
  NodeConnectionObject obj;

  const char* ski;
  char* ship_id;
  ShipConnectionObject* connection;
  /**
   * Other connection to the same peer, kept open while a double connection is
   * resolved (SHIP 12.2.3). Only set while connection is set.
   */
  ShipConnectionObject* superseded;
  /** The connection this node dialled, while it is open */
  const ShipConnectionObject* dialed_connection;
  /** The dialled connection has not been answered by the peer yet */
  bool dial_in_flight;
  /**
   * The current connection is an incoming one that set another connection
   * aside, and the peer has not sent its CMI message yet.
   */
  bool incoming_double_pending;
  /** A dial to this peer waits for the node's dial slot */
  bool dial_deferred;
  /**
   * No dial to this peer starts while set, see SHIP_NODE_PEER_REDIAL_GRACE_MS.
   * The retry timer runs while it is set and clears it when it ends.
   */
  bool redial_grace;
  uint64_t pending_approval_id;
  int attempt_cnt;
  bool is_attempt_running;
  bool handshake_complete;
  /** Whether the superseded connection reached data exchange */
  bool superseded_handshake_complete;
  /**
   * Writer of the connection the peer's SPINE remote device was set up for,
   * compared by identity only. A peer has one remote device whichever of its
   * connections set it up.
   */
  const DataWriterObject* device_writer;
  bool is_trusted;
  bool provisional;
  bool trusted_by_pairing;
  /** Expected certificate fingerprint, from configuration or an accepted pairing request. */
  char* expected_fingerprint;
  /** Fingerprint of the certificate presented on the current incoming connection. */
  char* peer_fingerprint;
  ServiceDetails* service_details;
  struct ShipNode* owner;
  EebusTimerObject* retry_timer;
};

#define NODE_CONNECTION(obj) ((NodeConnection*)(obj))

/** Caller holds the node mutex. A token also distinguishes reused addresses. */
static inline bool
NodeConnectionHasPendingApproval(const NodeConnection* self, const ShipConnectionObject* sc, uint64_t approval_id) {
  return (self != NULL) && (sc != NULL) && (self->connection == sc) && (approval_id != 0)
         && (self->pending_approval_id == approval_id);
}

/**
 * Caller holds the node mutex. The connection set aside is this node's dial
 * and the peer has not answered its CMI message yet.
 */
static inline bool NodeConnectionIsSupersededDialPending(const NodeConnection* self) {
  return (self != NULL) && self->dial_in_flight && (self->dialed_connection != NULL)
         && (self->superseded == self->dialed_connection);
}

/**
 * Caller holds the node mutex. The current connection is an incoming one that
 * set an older connection aside, and the peer has not sent its CMI message yet.
 * Until it has, the older connection is not closed: a peer may drop the new
 * connection at once, and then the older one is all the node has left.
 */
static inline bool NodeConnectionIsIncomingDoublePending(const NodeConnection* self) {
  return (self != NULL) && self->incoming_double_pending && (self->connection != NULL)
         && (self->superseded != NULL);
}

#ifdef __cplusplus
}  // extern "C"
#endif  // __cplusplus

#endif  // SRC_SHIP_SHIP_NODE_NODE_CONNECTION_INTERNAL_H_
