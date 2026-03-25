;; Obelisk Registry Chain - Monumental, enduring record structure and Decentralized Registry Protocol for Immutable Data Structures

;; Protocol-level response codes for transaction outcomes
(define-constant ERR_INSUFFICIENT_AUTHORIZATION (err u400))
(define-constant ERR_ENTITY_NOT_FOUND (err u401))
(define-constant ERR_ENTITY_ALREADY_EXISTS (err u402))
(define-constant ERR_INVALID_STRING_BOUNDS (err u403))
(define-constant ERR_VALUE_OUT_OF_RANGE (err u404))
(define-constant ERR_AUTHENTICATION_FAILURE (err u405))
(define-constant ERR_CERTIFIER_LACKS_CREDENTIALS (err u406))
(define-constant ERR_MALFORMED_CATEGORY_SET (err u407))
(define-constant ERR_PERMISSION_DENIED (err u408))
(define-constant ERR_PROTOCOL_SUSPENDED (err u409))

;; System-wide configuration and state variables
(define-data-var registry-entry-sequence uint u0)
(define-data-var protocol-operational-flag bool true)
(define-data-var critical-shutdown-mode bool false)

;; Principal identifiers for contract execution context
(define-constant DEPLOYER_ADDRESS contract-caller)
(define-constant SENDER_ADDRESS tx-sender)

;; Data structure for certifier reputation and authority
(define-map certifier-authorization-store
  { certifier-address: principal }
  {
    is-authorized: bool,
    specialization-tags: (list 5 (string-ascii 16)),
    accreditation-source: principal,
    credential-valid-until: uint
  }
)

;; Data structure for tracking all protocol interactions
(define-map historical-transaction-log
  { transaction-sequence: uint }
  {
    target-entity-id: uint,
    action-descriptor: (string-ascii 32),
    initiator-address: principal,
    block-timestamp: uint,
    transaction-result: bool
  }
)

;; Data structure for managing time-limited access grants
(define-map access-authorization-registry
  { entity-id: uint, accessor-address: principal }
  { 
    is-access-allowed: bool,
    clearance-tier: uint,
    valid-until-block: uint
  }
)

;; Primary repository for immutable entity records
(define-map entity-data-repository
  { entity-id: uint }
  {
    unique-identifier: (string-ascii 64),
    assigned-certifier: principal,
    content-byte-count: uint,
    registered-at-block: uint,
    supplemental-notes: (string-ascii 128),
    classification-terms: (list 10 (string-ascii 32)),
    urgency-rating: uint,
    verification-hash: uint
  }
)

;; Utility function to validate urgency rating within acceptable bounds
(define-private (is-urgency-valid (rating-value uint))
  (and (>= rating-value u1) (<= rating-value u5))
)

;; Utility function to compute simple verification hash
(define-private (compute-verification-hash (identifier (string-ascii 64)) (byte-count uint))
  (+ (len identifier) byte-count)
)

;; Utility function to check if entity exists in repository
(define-private (does-entity-exist (entity-id uint))
  (begin
    (asserts! (> entity-id u0) false)
    (is-some (map-get? entity-data-repository { entity-id: entity-id }))
  )
)

;; Utility function to verify classification term format
(define-private (is-term-valid (term-value (string-ascii 32)))
  (and 
    (>= (len term-value) u1)
    (<= (len term-value) u32)
    (not (is-eq term-value ""))
  )
)

;; Utility function to check active access permissions with expiration
(define-private (has-valid-access (entity-id uint) (accessor-address principal))
  (let
    (
      (access-record (map-get? access-authorization-registry 
        { entity-id: entity-id, accessor-address: accessor-address }))
    )
    (match access-record
      grant-info
        (and 
          (get is-access-allowed grant-info)
          (> (get valid-until-block grant-info) block-height)
        )
      false
    )
  )
)

;; Utility function to verify certifier ownership of entity
(define-private (is-certifier-authorized (entity-id uint) (certifier-address principal))
  (let
    (
      (entity-info (map-get? entity-data-repository { entity-id: entity-id }))
    )
    (match entity-info
      entity-details 
        (and 
          (is-eq (get assigned-certifier entity-details) certifier-address)
          (is-some (map-get? certifier-authorization-store { certifier-address: certifier-address }))
        )
      false
    )
  )
)

;; Fold accumulator for validating all classification terms
(define-private (validate-term-accumulator (term (string-ascii 32)) (valid-so-far bool))
  (and valid-so-far (is-term-valid term))
)

;; Utility function to retrieve entity content size
(define-private (get-entity-byte-count (entity-id uint))
  (let
    (
      (entity-info (map-get? entity-data-repository { entity-id: entity-id }))
    )
    (match entity-info
      entity-details (get content-byte-count entity-details)
      u0
    )
  )
)

;; Public endpoint for creating new registry entries
(define-public (create-permanent-record 
  (unique-identifier (string-ascii 64))
  (supplemental-notes (string-ascii 128))
  (classification-terms (list 10 (string-ascii 32)))
  (urgency-rating uint))
  (let
    (
      (next-entity-id (+ (var-get registry-entry-sequence) u1))
      (current-block-height block-height)
      (total-content-size (+ (len unique-identifier) (len supplemental-notes)))
      (certifier-record (map-get? certifier-authorization-store { certifier-address: tx-sender }))
    )
    ;; Verify protocol is not in shutdown mode
    (asserts! (var-get protocol-operational-flag) ERR_PROTOCOL_SUSPENDED)
    (asserts! (not (var-get critical-shutdown-mode)) ERR_INSUFFICIENT_AUTHORIZATION)
    (asserts! (is-some certifier-record) ERR_CERTIFIER_LACKS_CREDENTIALS)

    ;; Validate unique identifier length constraints
    (asserts! (and (>= (len unique-identifier) u3) (<= (len unique-identifier) u64)) ERR_INVALID_STRING_BOUNDS)
    (asserts! (not (is-eq unique-identifier "")) ERR_INVALID_STRING_BOUNDS)

    ;; Validate supplemental notes length constraints
    (asserts! (and (>= (len supplemental-notes) u5) (<= (len supplemental-notes) u128)) ERR_INVALID_STRING_BOUNDS)
    (asserts! (not (is-eq supplemental-notes "")) ERR_INVALID_STRING_BOUNDS)

    ;; Validate classification terms structure and content
    (asserts! (> (len classification-terms) u0) ERR_MALFORMED_CATEGORY_SET)
    (asserts! (fold validate-term-accumulator classification-terms true) ERR_MALFORMED_CATEGORY_SET)

    ;; Validate urgency rating is within acceptable range
    (asserts! (is-urgency-valid urgency-rating) ERR_VALUE_OUT_OF_RANGE)

    ;; Enforce total content size limit
    (asserts! (<= total-content-size u1000) ERR_VALUE_OUT_OF_RANGE)

    ;; Record transaction in audit log
    (map-insert historical-transaction-log
      { transaction-sequence: next-entity-id }
      {
        target-entity-id: next-entity-id,
        action-descriptor: "RECORD_CREATION",
        initiator-address: tx-sender,
        block-timestamp: current-block-height,
        transaction-result: true
      }
    )

    ;; Increment global sequence counter
    (var-set registry-entry-sequence next-entity-id)

    ;; Return newly created entity identifier
    (ok next-entity-id)
  )
)

;; Public endpoint for granting time-limited emergency access
(define-public (grant-emergency-access 
  (entity-id uint) 
  (emergency-certifier-address principal)
  (access-justification (string-ascii 64))
  (duration-in-blocks uint))
  (let
    (
      (entity-record (unwrap! (map-get? entity-data-repository { entity-id: entity-id }) ERR_ENTITY_NOT_FOUND))
      (certifier-record (unwrap! (map-get? certifier-authorization-store { certifier-address: emergency-certifier-address }) ERR_CERTIFIER_LACKS_CREDENTIALS))
      (current-block-height block-height)
      (access-expires-at (+ block-height duration-in-blocks))
      (log-sequence-id (+ entity-id u3000000))
      (original-certifier (get assigned-certifier entity-record))
    )
    ;; Verify protocol operational status
    (asserts! (var-get protocol-operational-flag) ERR_PROTOCOL_SUSPENDED)
    (asserts! (not (var-get critical-shutdown-mode)) ERR_INSUFFICIENT_AUTHORIZATION)

    ;; Verify entity exists in repository
    (asserts! (does-entity-exist entity-id) ERR_ENTITY_NOT_FOUND)

    ;; Verify emergency certifier has valid credentials
    (asserts! (get is-authorized certifier-record) ERR_CERTIFIER_LACKS_CREDENTIALS)
    (asserts! (> (get credential-valid-until certifier-record) block-height) ERR_CERTIFIER_LACKS_CREDENTIALS)

    ;; Validate access justification text
    (asserts! (and (>= (len access-justification) u10) (<= (len access-justification) u64)) ERR_INVALID_STRING_BOUNDS)
    (asserts! (not (is-eq access-justification "")) ERR_INVALID_STRING_BOUNDS)

    ;; Validate access duration parameters
    (asserts! (and (>= duration-in-blocks u144) (<= duration-in-blocks u1440)) ERR_VALUE_OUT_OF_RANGE)

    ;; Prevent certifier from granting access to themselves
    (asserts! (not (is-eq tx-sender original-certifier)) ERR_AUTHENTICATION_FAILURE)

    ;; Log emergency access grant in audit trail
    (map-insert historical-transaction-log
      { transaction-sequence: log-sequence-id }
      {
        target-entity-id: entity-id,
        action-descriptor: "EMERGENCY_OVERRIDE",
        initiator-address: tx-sender,
        block-timestamp: current-block-height,
        transaction-result: true
      }
    )

    ;; Return detailed emergency access grant information
    (ok {
      emergency-access-granted: true,
      authorized-medical-authority: emergency-certifier-address,
      access-expiration-block: access-expires-at,
      original-responsible-authority: original-certifier,
      emergency-timestamp: current-block-height,
      override-operation-id: log-sequence-id
    })
  )
)

;; Public endpoint for transferring entity ownership between certifiers
(define-public (transfer-record-ownership (entity-id uint) (new-certifier-address principal))
  (let
    (
      (existing-entity (unwrap! (map-get? entity-data-repository { entity-id: entity-id }) ERR_ENTITY_NOT_FOUND))
      (transfer-block-height block-height)
    )
    ;; Verify entity exists before transfer
    (asserts! (does-entity-exist entity-id) ERR_ENTITY_NOT_FOUND)
    ;; Verify sender is current certifier
    (asserts! (is-eq (get assigned-certifier existing-entity) tx-sender) ERR_AUTHENTICATION_FAILURE)
    ;; Verify protocol is operational
    (asserts! (var-get protocol-operational-flag) ERR_PROTOCOL_SUSPENDED)

    ;; Update entity with new certifier assignment
    (map-set entity-data-repository
      { entity-id: entity-id }
      (merge existing-entity { assigned-certifier: new-certifier-address })
    )

    ;; Log ownership transfer in audit trail
    (map-insert historical-transaction-log
      { transaction-sequence: (+ entity-id u1000000) }
      {
        target-entity-id: entity-id,
        action-descriptor: "CUSTODIANSHIP_TRANSFER",
        initiator-address: tx-sender,
        block-timestamp: transfer-block-height,
        transaction-result: true
      }
    )

    (ok true)
  )
)

