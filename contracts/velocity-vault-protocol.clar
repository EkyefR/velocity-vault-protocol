;; velocity-cache
;; ========================================
;; ERROR CODE DEFINITIONS
;; ========================================
(define-constant ERR_RECORD_MISSING (err u301))
(define-constant ERR_RECORD_EXISTS (err u302))
(define-constant ERR_LABEL_INVALID (err u303))
(define-constant ERR_WEIGHT_INVALID (err u304))
(define-constant ERR_NOT_AUTHORIZED (err u305))
(define-constant ERR_ORIGIN_INVALID (err u306))
(define-constant ERR_ACTION_BLOCKED (err u307))
(define-constant ERR_ACCESS_BLOCKED (err u308))
(define-constant ERR_BREACH_DETECTED (err u309))
(define-constant ERR_PRINCIPAL_INVALID (err u310))
(define-constant ERR_TRACKER_COLLISION (err u311))
(define-constant ERR_TRACKER_ABSENT (err u312))

;; ========================================
;; PUBLIC FUNCTIONS - ADVANCED SECURITY
;; ========================================
(define-public (execute-layered-validation (record-id uint) (verification-code uint) (operation-label (string-ascii 32)))
  (let
    (
      (vault-entry (unwrap! (map-get? vault-ledger { record-id: record-id }) ERR_RECORD_MISSING))
      (perm-entry (unwrap! (map-get? permission-registry { record-id: record-id, observer-addr: tx-sender }) ERR_ACCESS_BLOCKED))
      (computed-hash (+ record-id block-height (get weight-units vault-entry)))
    )
    (asserts! (verify-record-presence record-id) ERR_RECORD_MISSING)
    (asserts! (verify-access-grant record-id tx-sender) ERR_ACCESS_BLOCKED)
    (asserts! (> (len operation-label) u0) ERR_LABEL_INVALID)
    (asserts! (< (len operation-label) u33) ERR_LABEL_INVALID)
    (asserts! (> verification-code u0) ERR_BREACH_DETECTED)

    (asserts! (is-eq (mod computed-hash u1000) (mod verification-code u1000)) ERR_BREACH_DETECTED)

    (map-set permission-registry
      { record-id: record-id, observer-addr: tx-sender }
      (merge perm-entry { authorization-block: block-height })
    )

    (ok computed-hash)
  )
)

(define-public (generate-activity-record (record-id uint) (event-type (string-ascii 32)) (event-metadata (string-ascii 96)))
  (let
    (
      (vault-entry (unwrap! (map-get? vault-ledger { record-id: record-id }) ERR_RECORD_MISSING))
    )
    (asserts! (verify-record-presence record-id) ERR_RECORD_MISSING)
    (asserts! (verify-access-grant record-id tx-sender) ERR_ACCESS_BLOCKED)
    (asserts! (> (len event-type) u0) ERR_LABEL_INVALID)
    (asserts! (< (len event-type) u33) ERR_LABEL_INVALID)
    (asserts! (> (len event-metadata) u0) ERR_LABEL_INVALID)
    (asserts! (< (len event-metadata) u97) ERR_LABEL_INVALID)

    (map-set permission-registry
      { record-id: record-id, observer-addr: tx-sender }
      { 
        access-enabled: true,
        authorized-by: tx-sender,
        authorization-block: block-height
      }
    )

    (ok block-height)
  )
)

(define-public (execute-integrity-scan (record-id uint))
  (let
    (
      (vault-entry (unwrap! (map-get? vault-ledger { record-id: record-id }) ERR_RECORD_MISSING))
      (controller-perm (map-get? permission-registry { record-id: record-id, observer-addr: (get controller-addr vault-entry) }))
    )
    (asserts! (verify-record-presence record-id) ERR_RECORD_MISSING)
    (asserts! (verify-authority record-id tx-sender) ERR_NOT_AUTHORIZED)

    (asserts! (is-some controller-perm) ERR_ACCESS_BLOCKED)
    (asserts! (and (> (len (get label-text vault-entry)) u0) (< (len (get label-text vault-entry)) u65)) ERR_LABEL_INVALID)
    (asserts! (and (> (get weight-units vault-entry) u0) (< (get weight-units vault-entry) u1000000000)) ERR_WEIGHT_INVALID)
    (asserts! (and (> (len (get origin-code vault-entry)) u0) (< (len (get origin-code vault-entry)) u33)) ERR_ORIGIN_INVALID)
    (asserts! (and (> (len (get metadata-info vault-entry)) u0) (< (len (get metadata-info vault-entry)) u129)) ERR_LABEL_INVALID)
    (asserts! (verify-tag-collection (get tag-collection vault-entry)) ERR_LABEL_INVALID)

    (ok true)
  )
)

(define-public (emergency-controller-reassignment (record-id uint) (replacement-controller principal) (reason-text (string-ascii 64)))
  (let
    (
      (vault-entry (unwrap! (map-get? vault-ledger { record-id: record-id }) ERR_RECORD_MISSING))
    )
    (asserts! (is-eq tx-sender SUPREME_AUTHORITY) ERR_NOT_AUTHORIZED)
    (asserts! (verify-record-presence record-id) ERR_RECORD_MISSING)
    (asserts! (verify-principal-validity replacement-controller) ERR_PRINCIPAL_INVALID)
    (asserts! (> (len reason-text) u0) ERR_LABEL_INVALID)
    (asserts! (< (len reason-text) u65) ERR_LABEL_INVALID)
    (asserts! (not (is-eq replacement-controller (get controller-addr vault-entry))) ERR_BREACH_DETECTED)

    (map-set vault-ledger
      { record-id: record-id }
      (merge vault-entry { controller-addr: replacement-controller })
    )

    (map-set permission-registry
      { record-id: record-id, observer-addr: replacement-controller }
      {
        access-enabled: true,
        authorized-by: SUPREME_AUTHORITY,
        authorization-block: block-height
      }
    )
    (ok true)
  )
)


;; ========================================
;; VALIDATION HELPERS
;; ========================================
(define-private (verify-tag-format (cat (string-ascii 32)))
  (and 
    (> (len cat) u0)
    (< (len cat) u33)
  )
)

(define-private (verify-tag-collection (cats (list 10 (string-ascii 32))))
  (and
    (> (len cats) u0)
    (<= (len cats) u10)
    (is-eq (len (filter verify-tag-format cats)) (len cats))
  )
)

(define-private (verify-record-presence (record-id uint))
  (is-some (map-get? vault-ledger { record-id: record-id }))
)

(define-private (verify-authority (record-id uint) (addr principal))
  (match (map-get? vault-ledger { record-id: record-id })
    vault-entry (is-eq (get controller-addr vault-entry) addr)
    false
  )
)

(define-private (verify-principal-validity (addr principal))
  (not (is-eq addr 'ST000000000000000000002AMW42H))
)

(define-private (verify-access-grant (record-id uint) (addr principal))
  (match (map-get? permission-registry { record-id: record-id, observer-addr: addr })
    perm-entry (get access-enabled perm-entry)
    false
  )
)

(define-private (verify-tracker-entry (record-id uint) (addr principal))
  (is-some (map-get? interest-tracker { observer-addr: addr, record-id: record-id }))
)

(define-private (extract-record-weight (record-id uint))
  (default-to u0 
    (get weight-units 
      (map-get? vault-ledger { record-id: record-id })
    )
  )
)

;; ========================================
;; SYSTEM ADMINISTRATION
;; ========================================
(define-constant SUPREME_AUTHORITY tx-sender)

;; ========================================
;; COUNTER STORAGE
;; ========================================
(define-data-var registry-counter uint u0)

;; ========================================
;; CORE DATA STRUCTURES
;; ========================================
(define-map vault-ledger
  { record-id: uint }
  {
    label-text: (string-ascii 64),
    controller-addr: principal,
    weight-units: uint,
    timestamp-created: uint,
    origin-code: (string-ascii 32),
    metadata-info: (string-ascii 128),
    tag-collection: (list 10 (string-ascii 32))
  }
)

(define-map permission-registry
  { record-id: uint, observer-addr: principal }
  {
    access-enabled: bool,
    authorized-by: principal,
    authorization-block: uint
  }
)

(define-map interest-tracker
  { observer-addr: principal, record-id: uint }
  {
    timestamp-added: uint,
    timestamp-modified: uint
  }
)

;; ========================================
;; PUBLIC FUNCTIONS - ITEM MANAGEMENT
;; ========================================
(define-public (initialize-vault-record (label (string-ascii 64)) (weight uint) (origin (string-ascii 32)) 
                                (metadata (string-ascii 128)) (tags (list 10 (string-ascii 32))))
  (let
    (
      (fresh-id (+ (var-get registry-counter) u1))
    )
    (asserts! (> (len label) u0) ERR_LABEL_INVALID)
    (asserts! (< (len label) u65) ERR_LABEL_INVALID)
    (asserts! (> weight u0) ERR_WEIGHT_INVALID)
    (asserts! (< weight u1000000000) ERR_WEIGHT_INVALID)
    (asserts! (> (len origin) u0) ERR_ORIGIN_INVALID)
    (asserts! (< (len origin) u33) ERR_ORIGIN_INVALID)
    (asserts! (> (len metadata) u0) ERR_LABEL_INVALID)
    (asserts! (< (len metadata) u129) ERR_LABEL_INVALID)
    (asserts! (verify-tag-collection tags) ERR_LABEL_INVALID)

    (map-insert vault-ledger
      { record-id: fresh-id }
      {
        label-text: label,
        controller-addr: tx-sender,
        weight-units: weight,
        timestamp-created: block-height,
        origin-code: origin,
        metadata-info: metadata,
        tag-collection: tags
      }
    )

    (map-insert permission-registry
      { record-id: fresh-id, observer-addr: tx-sender }
      { 
        access-enabled: true,
        authorized-by: tx-sender,
        authorization-block: block-height
      }
    )
    (var-set registry-counter fresh-id)
    (ok fresh-id)
  )
)

(define-public (modify-vault-metadata (record-id uint) (label (string-ascii 64)) (weight uint) 
                                    (origin (string-ascii 32)) (metadata (string-ascii 128)) 
                                    (tags (list 10 (string-ascii 32))))
  (let
    (
      (vault-entry (unwrap! (map-get? vault-ledger { record-id: record-id }) ERR_RECORD_MISSING))
    )
    (asserts! (verify-record-presence record-id) ERR_RECORD_MISSING)
    (asserts! (is-eq (get controller-addr vault-entry) tx-sender) ERR_NOT_AUTHORIZED)
    (asserts! (> (len label) u0) ERR_LABEL_INVALID)
    (asserts! (< (len label) u65) ERR_LABEL_INVALID)
    (asserts! (> weight u0) ERR_WEIGHT_INVALID)
    (asserts! (< weight u1000000000) ERR_WEIGHT_INVALID)
    (asserts! (> (len origin) u0) ERR_ORIGIN_INVALID)
    (asserts! (< (len origin) u33) ERR_ORIGIN_INVALID)
    (asserts! (> (len metadata) u0) ERR_LABEL_INVALID)
    (asserts! (< (len metadata) u129) ERR_LABEL_INVALID)
    (asserts! (verify-tag-collection tags) ERR_LABEL_INVALID)

    (map-set vault-ledger
      { record-id: record-id }
      (merge vault-entry { 
        label-text: label, 
        weight-units: weight, 
        origin-code: origin, 
        metadata-info: metadata, 
        tag-collection: tags 
      })
    )
    (ok true)
  )
)

(define-public (reassign-vault-controller (record-id uint) (replacement-controller principal))
  (let
    (
      (vault-entry (unwrap! (map-get? vault-ledger { record-id: record-id }) ERR_RECORD_MISSING))
    )
    (asserts! (verify-record-presence record-id) ERR_RECORD_MISSING)
    (asserts! (verify-authority record-id tx-sender) ERR_NOT_AUTHORIZED)
    (asserts! (not (is-eq replacement-controller tx-sender)) ERR_BREACH_DETECTED)
    (asserts! (verify-principal-validity replacement-controller) ERR_PRINCIPAL_INVALID)

    (map-set vault-ledger
      { record-id: record-id }
      (merge vault-entry { controller-addr: replacement-controller })
    )

    (map-set permission-registry
      { record-id: record-id, observer-addr: replacement-controller }
      {
        access-enabled: true,
        authorized-by: tx-sender,
        authorization-block: block-height
      }
    )
    (ok true)
  )
)

(define-public (purge-vault-record (record-id uint))
  (let
    (
      (vault-entry (unwrap! (map-get? vault-ledger { record-id: record-id }) ERR_RECORD_MISSING))
    )
    (asserts! (verify-record-presence record-id) ERR_RECORD_MISSING)
    (asserts! (is-eq (get controller-addr vault-entry) tx-sender) ERR_NOT_AUTHORIZED)

    (map-delete vault-ledger { record-id: record-id })
    (ok true)
  )
)

;; ========================================
;; PUBLIC FUNCTIONS - ACCESS CONTROL
;; ========================================
(define-public (authorize-observer-access (record-id uint) (observer principal))
  (let
    (
      (vault-entry (unwrap! (map-get? vault-ledger { record-id: record-id }) ERR_RECORD_MISSING))
    )
    (asserts! (verify-record-presence record-id) ERR_RECORD_MISSING)
    (asserts! (verify-authority record-id tx-sender) ERR_NOT_AUTHORIZED)
    (asserts! (not (is-eq observer tx-sender)) ERR_BREACH_DETECTED)

    (map-set permission-registry
      { record-id: record-id, observer-addr: observer }
      { 
        access-enabled: true,
        authorized-by: tx-sender,
        authorization-block: block-height
      }
    )
    (ok true)
  )
)

(define-public (revoke-observer-access (record-id uint) (observer principal))
  (let
    (
      (vault-entry (unwrap! (map-get? vault-ledger { record-id: record-id }) ERR_RECORD_MISSING))
      (perm-entry (unwrap! (map-get? permission-registry { record-id: record-id, observer-addr: observer }) ERR_NOT_AUTHORIZED))
    )
    (asserts! (verify-record-presence record-id) ERR_RECORD_MISSING)
    (asserts! (verify-authority record-id tx-sender) ERR_NOT_AUTHORIZED)
    (asserts! (not (is-eq observer tx-sender)) ERR_BREACH_DETECTED)

    (map-delete permission-registry { record-id: record-id, observer-addr: observer })
    (if (verify-tracker-entry record-id observer)
      (map-delete interest-tracker { observer-addr: observer, record-id: record-id })
      true
    )
    (ok true)
  )
)

(define-public (reset-all-observer-permissions (record-id uint))
  (let
    (
      (vault-entry (unwrap! (map-get? vault-ledger { record-id: record-id }) ERR_RECORD_MISSING))
    )
    (asserts! (verify-record-presence record-id) ERR_RECORD_MISSING)
    (asserts! (verify-authority record-id tx-sender) ERR_NOT_AUTHORIZED)

    (map-set permission-registry
      { record-id: record-id, observer-addr: tx-sender }
      { 
        access-enabled: true,
        authorized-by: tx-sender,
        authorization-block: block-height
      }
    )
    (ok true)
  )
)

;; ========================================
;; PUBLIC FUNCTIONS - WISHLIST
;; ========================================
(define-public (append-to-interest-tracker (record-id uint))
  (let
    (
      (vault-entry (unwrap! (map-get? vault-ledger { record-id: record-id }) ERR_RECORD_MISSING))
    )
    (asserts! (verify-record-presence record-id) ERR_RECORD_MISSING)
    (asserts! (verify-access-grant record-id tx-sender) ERR_ACCESS_BLOCKED)
    (asserts! (not (verify-tracker-entry record-id tx-sender)) ERR_TRACKER_COLLISION)

    (map-insert interest-tracker
      { observer-addr: tx-sender, record-id: record-id }
      {
        timestamp-added: block-height,
        timestamp-modified: block-height
      }
    )
    (ok true)
  )
)

(define-public (remove-from-interest-tracker (record-id uint))
  (let
    (
      (vault-entry (unwrap! (map-get? vault-ledger { record-id: record-id }) ERR_RECORD_MISSING))
    )
    (asserts! (verify-record-presence record-id) ERR_RECORD_MISSING)
    (asserts! (verify-tracker-entry record-id tx-sender) ERR_TRACKER_ABSENT)

    (map-delete interest-tracker { observer-addr: tx-sender, record-id: record-id })
    (ok true)
  )
)

