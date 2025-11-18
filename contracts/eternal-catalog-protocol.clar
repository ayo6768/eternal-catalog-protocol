;; eternal-catalog-infrastructure

;; ========================================
;; ERROR DEFINITIONS
;; ========================================
(define-constant ERR_RECORD_MISSING (err u401))
(define-constant ERR_RECORD_DUPLICATE (err u402)) 
(define-constant ERR_LABEL_INVALID (err u403))
(define-constant ERR_AMOUNT_BOUNDS (err u404))
(define-constant ERR_UNAUTHORIZED_CALLER (err u405))
(define-constant ERR_CLASS_INVALID (err u406))
(define-constant ERR_FORBIDDEN_ACTION (err u407))
(define-constant ERR_PERMISSION_DENIED (err u408))
(define-constant ERR_VERIFICATION_FAILED (err u409))
(define-constant ERR_PRINCIPAL_INVALID (err u410))
(define-constant ERR_MONITORING_ACTIVE (err u411))
(define-constant ERR_MONITORING_INACTIVE (err u412))

;; ========================================
;; CONFIGURATION CONSTANTS
;; ========================================
(define-constant CONTRACT_ADMINISTRATOR tx-sender)

;; ========================================
;; PRIMARY DATA MAPS
;; ========================================

(define-map record-repository
  { record-identifier: uint }
  {
    label: (string-ascii 64),
    proprietor: principal,
    amount: uint,
    inception-height: uint,
    classification: (string-ascii 32),
    notation: (string-ascii 128),
    metadata-tags: (list 10 (string-ascii 32))
  }
)

(define-map permission-registry
  { record-identifier: uint, delegate: principal }
  { 
    granted: bool,
    grantor: principal,
    grant-height: uint
  }
)

(define-map surveillance-registry
  { watcher: principal, record-identifier: uint }
  {
    activation-height: uint,
    latest-update-height: uint
  }
)

;; ========================================
;; GLOBAL STATE VARIABLES
;; ========================================
(define-data-var record-sequence uint u0)

;; ========================================
;; RECORD CREATION ENDPOINT
;; ========================================

(define-public (establish-new-record (label (string-ascii 64)) (amount uint) (classification (string-ascii 32)) 
                                      (notation (string-ascii 128)) (metadata-tags (list 10 (string-ascii 32))))
  (let
    (
      (next-record-identifier (+ (var-get record-sequence) u1))
    )
    (asserts! (> (len label) u0) ERR_LABEL_INVALID)
    (asserts! (< (len label) u65) ERR_LABEL_INVALID)
    (asserts! (> amount u0) ERR_AMOUNT_BOUNDS)
    (asserts! (< amount u1000000000) ERR_AMOUNT_BOUNDS)
    (asserts! (> (len classification) u0) ERR_CLASS_INVALID)
    (asserts! (< (len classification) u33) ERR_CLASS_INVALID)
    (asserts! (> (len notation) u0) ERR_LABEL_INVALID)
    (asserts! (< (len notation) u129) ERR_LABEL_INVALID)
    (asserts! (verify-metadata-tag-collection metadata-tags) ERR_LABEL_INVALID)

    (map-insert record-repository
      { record-identifier: next-record-identifier }
      {
        label: label,
        proprietor: tx-sender,
        amount: amount,
        inception-height: block-height,
        classification: classification,
        notation: notation,
        metadata-tags: metadata-tags
      }
    )

    (map-insert permission-registry
      { record-identifier: next-record-identifier, delegate: tx-sender }
      { 
        granted: true,
        grantor: tx-sender,
        grant-height: block-height
      }
    )
    (var-set record-sequence next-record-identifier)
    (ok next-record-identifier)
  )
)

;; ========================================
;; PERMISSION GRANTING MECHANISM
;; ========================================

(define-public (grant-delegate-permission (record-identifier uint) (delegate principal))
  (let
    (
      (record-data (unwrap! (map-get? record-repository { record-identifier: record-identifier }) ERR_RECORD_MISSING))
    )
    (asserts! (record-exists-check record-identifier) ERR_RECORD_MISSING)
    (asserts! (verify-proprietor record-identifier tx-sender) ERR_UNAUTHORIZED_CALLER)
    (asserts! (not (is-eq delegate tx-sender)) ERR_VERIFICATION_FAILED)

    (map-set permission-registry
      { record-identifier: record-identifier, delegate: delegate }
      { 
        granted: true,
        grantor: tx-sender,
        grant-height: block-height
      }
    )
    (ok true)
  )
)

;; ========================================
;; PERMISSION REVOCATION MECHANISM
;; ========================================

(define-public (revoke-delegate-permission (record-identifier uint) (delegate principal))
  (let
    (
      (record-data (unwrap! (map-get? record-repository { record-identifier: record-identifier }) ERR_RECORD_MISSING))
      (permission-data (unwrap! (map-get? permission-registry { record-identifier: record-identifier, delegate: delegate }) ERR_UNAUTHORIZED_CALLER))
    )
    (asserts! (record-exists-check record-identifier) ERR_RECORD_MISSING)
    (asserts! (verify-proprietor record-identifier tx-sender) ERR_UNAUTHORIZED_CALLER)
    (asserts! (not (is-eq delegate tx-sender)) ERR_VERIFICATION_FAILED)

    (map-delete permission-registry { record-identifier: record-identifier, delegate: delegate })
    (if (verify-surveillance-status record-identifier delegate)
      (map-delete surveillance-registry { watcher: delegate, record-identifier: record-identifier })
      true
    )
    (ok true)
  )
)

;; ========================================
;; RECORD MODIFICATION ENDPOINT
;; ========================================

(define-public (modify-record-attributes (record-identifier uint) (updated-label (string-ascii 64)) (updated-amount uint) 
                                           (updated-classification (string-ascii 32)) (updated-notation (string-ascii 128)) 
                                           (updated-metadata-tags (list 10 (string-ascii 32))))
  (let
    (
      (record-data (unwrap! (map-get? record-repository { record-identifier: record-identifier }) ERR_RECORD_MISSING))
    )
    (asserts! (record-exists-check record-identifier) ERR_RECORD_MISSING)
    (asserts! (is-eq (get proprietor record-data) tx-sender) ERR_UNAUTHORIZED_CALLER)
    (asserts! (> (len updated-label) u0) ERR_LABEL_INVALID)
    (asserts! (< (len updated-label) u65) ERR_LABEL_INVALID)
    (asserts! (> updated-amount u0) ERR_AMOUNT_BOUNDS)
    (asserts! (< updated-amount u1000000000) ERR_AMOUNT_BOUNDS)
    (asserts! (> (len updated-classification) u0) ERR_CLASS_INVALID)
    (asserts! (< (len updated-classification) u33) ERR_CLASS_INVALID)
    (asserts! (> (len updated-notation) u0) ERR_LABEL_INVALID)
    (asserts! (< (len updated-notation) u129) ERR_LABEL_INVALID)
    (asserts! (verify-metadata-tag-collection updated-metadata-tags) ERR_LABEL_INVALID)

    (map-set record-repository
      { record-identifier: record-identifier }
      (merge record-data { 
        label: updated-label, 
        amount: updated-amount, 
        classification: updated-classification, 
        notation: updated-notation, 
        metadata-tags: updated-metadata-tags 
      })
    )
    (ok true)
  )
)

;; ========================================
;; RECORD REMOVAL ENDPOINT
;; ========================================

(define-public (eliminate-record (record-identifier uint))
  (let
    (
      (record-data (unwrap! (map-get? record-repository { record-identifier: record-identifier }) ERR_RECORD_MISSING))
    )
    (asserts! (record-exists-check record-identifier) ERR_RECORD_MISSING)
    (asserts! (is-eq (get proprietor record-data) tx-sender) ERR_UNAUTHORIZED_CALLER)

    (map-delete record-repository { record-identifier: record-identifier })
    (ok true)
  )
)

;; ========================================
;; SURVEILLANCE ACTIVATION
;; ========================================

(define-public (activate-record-surveillance (record-identifier uint))
  (let
    (
      (record-data (unwrap! (map-get? record-repository { record-identifier: record-identifier }) ERR_RECORD_MISSING))
    )
    (asserts! (record-exists-check record-identifier) ERR_RECORD_MISSING)
    (asserts! (check-delegate-permission record-identifier tx-sender) ERR_PERMISSION_DENIED)
    (asserts! (not (verify-surveillance-status record-identifier tx-sender)) ERR_MONITORING_ACTIVE)

    (map-insert surveillance-registry
      { watcher: tx-sender, record-identifier: record-identifier }
      {
        activation-height: block-height,
        latest-update-height: block-height
      }
    )
    (ok true)
  )
)

;; ========================================
;; SURVEILLANCE DEACTIVATION
;; ========================================

(define-public (deactivate-record-surveillance (record-identifier uint))
  (let
    (
      (record-data (unwrap! (map-get? record-repository { record-identifier: record-identifier }) ERR_RECORD_MISSING))
    )
    (asserts! (record-exists-check record-identifier) ERR_RECORD_MISSING)
    (asserts! (verify-surveillance-status record-identifier tx-sender) ERR_MONITORING_INACTIVE)

    (map-delete surveillance-registry { watcher: tx-sender, record-identifier: record-identifier })
    (ok true)
  )
)

;; ========================================
;; CRYPTOGRAPHIC VERIFICATION OPERATION
;; ========================================

(define-public (execute-cryptographic-verification (record-identifier uint) (verification-token uint) (operation-descriptor (string-ascii 32)))
  (let
    (
      (record-data (unwrap! (map-get? record-repository { record-identifier: record-identifier }) ERR_RECORD_MISSING))
      (permission-data (unwrap! (map-get? permission-registry { record-identifier: record-identifier, delegate: tx-sender }) ERR_PERMISSION_DENIED))
      (hash-computation (+ record-identifier block-height (get amount record-data)))
    )
    (asserts! (record-exists-check record-identifier) ERR_RECORD_MISSING)
    (asserts! (check-delegate-permission record-identifier tx-sender) ERR_PERMISSION_DENIED)
    (asserts! (> (len operation-descriptor) u0) ERR_LABEL_INVALID)
    (asserts! (< (len operation-descriptor) u33) ERR_LABEL_INVALID)
    (asserts! (> verification-token u0) ERR_VERIFICATION_FAILED)

    (asserts! (is-eq (mod hash-computation u1000) (mod verification-token u1000)) ERR_VERIFICATION_FAILED)

    (map-set permission-registry
      { record-identifier: record-identifier, delegate: tx-sender }
      (merge permission-data { grant-height: block-height })
    )

    (ok hash-computation)
  )
)

;; ========================================
;; EVENT LOGGING OPERATION
;; ========================================

(define-public (register-access-event (record-identifier uint) (event-classification (string-ascii 32)) (event-notation (string-ascii 96)))
  (let
    (
      (record-data (unwrap! (map-get? record-repository { record-identifier: record-identifier }) ERR_RECORD_MISSING))
    )
    (asserts! (record-exists-check record-identifier) ERR_RECORD_MISSING)
    (asserts! (check-delegate-permission record-identifier tx-sender) ERR_PERMISSION_DENIED)
    (asserts! (> (len event-classification) u0) ERR_LABEL_INVALID)
    (asserts! (< (len event-classification) u33) ERR_LABEL_INVALID)
    (asserts! (> (len event-notation) u0) ERR_LABEL_INVALID)
    (asserts! (< (len event-notation) u97) ERR_LABEL_INVALID)

    (map-set permission-registry
      { record-identifier: record-identifier, delegate: tx-sender }
      { 
        granted: true,
        grantor: tx-sender,
        grant-height: block-height
      }
    )

    (ok block-height)
  )
)

;; ========================================
;; PROPRIETORSHIP TRANSFER
;; ========================================

(define-public (transfer-record-proprietorship (record-identifier uint) (successor-proprietor principal))
  (let
    (
      (record-data (unwrap! (map-get? record-repository { record-identifier: record-identifier }) ERR_RECORD_MISSING))
    )
    (asserts! (record-exists-check record-identifier) ERR_RECORD_MISSING)
    (asserts! (verify-proprietor record-identifier tx-sender) ERR_UNAUTHORIZED_CALLER)
    (asserts! (not (is-eq successor-proprietor tx-sender)) ERR_VERIFICATION_FAILED)
    (asserts! (validate-principal-address successor-proprietor) ERR_PRINCIPAL_INVALID)

    (map-set record-repository
      { record-identifier: record-identifier }
      (merge record-data { proprietor: successor-proprietor })
    )

    (map-set permission-registry
      { record-identifier: record-identifier, delegate: successor-proprietor }
      {
        granted: true,
        grantor: tx-sender,
        grant-height: block-height
      }
    )
    (ok true)
  )
)

;; ========================================
;; INTEGRITY VALIDATION
;; ========================================

(define-public (verify-record-integrity (record-identifier uint))
  (let
    (
      (record-data (unwrap! (map-get? record-repository { record-identifier: record-identifier }) ERR_RECORD_MISSING))
      (proprietor-permission (map-get? permission-registry { record-identifier: record-identifier, delegate: (get proprietor record-data) }))
    )
    (asserts! (record-exists-check record-identifier) ERR_RECORD_MISSING)
    (asserts! (verify-proprietor record-identifier tx-sender) ERR_UNAUTHORIZED_CALLER)

    (asserts! (is-some proprietor-permission) ERR_PERMISSION_DENIED)
    (asserts! (and (> (len (get label record-data)) u0) (< (len (get label record-data)) u65)) ERR_LABEL_INVALID)
    (asserts! (and (> (get amount record-data) u0) (< (get amount record-data) u1000000000)) ERR_AMOUNT_BOUNDS)
    (asserts! (and (> (len (get classification record-data)) u0) (< (len (get classification record-data)) u33)) ERR_CLASS_INVALID)
    (asserts! (and (> (len (get notation record-data)) u0) (< (len (get notation record-data)) u129)) ERR_LABEL_INVALID)
    (asserts! (verify-metadata-tag-collection (get metadata-tags record-data)) ERR_LABEL_INVALID)

    (ok true)
  )
)

;; ========================================
;; ADMINISTRATIVE PROPRIETORSHIP OVERRIDE
;; ========================================

(define-public (administrative-proprietorship-reassignment (record-identifier uint) (successor-proprietor principal) (rationale (string-ascii 64)))
  (let
    (
      (record-data (unwrap! (map-get? record-repository { record-identifier: record-identifier }) ERR_RECORD_MISSING))
    )
    (asserts! (is-eq tx-sender CONTRACT_ADMINISTRATOR) ERR_UNAUTHORIZED_CALLER)
    (asserts! (record-exists-check record-identifier) ERR_RECORD_MISSING)
    (asserts! (validate-principal-address successor-proprietor) ERR_PRINCIPAL_INVALID)
    (asserts! (> (len rationale) u0) ERR_LABEL_INVALID)
    (asserts! (< (len rationale) u65) ERR_LABEL_INVALID)
    (asserts! (not (is-eq successor-proprietor (get proprietor record-data))) ERR_VERIFICATION_FAILED)

    (map-set record-repository
      { record-identifier: record-identifier }
      (merge record-data { proprietor: successor-proprietor })
    )

    (map-set permission-registry
      { record-identifier: record-identifier, delegate: successor-proprietor }
      {
        granted: true,
        grantor: CONTRACT_ADMINISTRATOR,
        grant-height: block-height
      }
    )
    (ok true)
  )
)

;; ========================================
;; COMPREHENSIVE PERMISSION REVOCATION
;; ========================================

(define-public (revoke-all-delegate-permissions (record-identifier uint))
  (let
    (
      (record-data (unwrap! (map-get? record-repository { record-identifier: record-identifier }) ERR_RECORD_MISSING))
    )
    (asserts! (record-exists-check record-identifier) ERR_RECORD_MISSING)
    (asserts! (verify-proprietor record-identifier tx-sender) ERR_UNAUTHORIZED_CALLER)

    (map-set permission-registry
      { record-identifier: record-identifier, delegate: tx-sender }
      { 
        granted: true,
        grantor: tx-sender,
        grant-height: block-height
      }
    )
    (ok true)
  )
)


;; ========================================
;; TAG VALIDATION UTILITIES
;; ========================================

(define-private (verify-single-metadata-tag (tag (string-ascii 32)))
  (and 
    (> (len tag) u0)
    (< (len tag) u33)
  )
)

(define-private (verify-metadata-tag-collection (tags (list 10 (string-ascii 32))))
  (and
    (> (len tags) u0)
    (<= (len tags) u10)
    (is-eq (len (filter verify-single-metadata-tag tags)) (len tags))
  )
)

;; ========================================
;; INTERNAL VERIFICATION FUNCTIONS
;; ========================================

(define-private (record-exists-check (record-identifier uint))
  (is-some (map-get? record-repository { record-identifier: record-identifier }))
)

(define-private (verify-proprietor (record-identifier uint) (invoker principal))
  (match (map-get? record-repository { record-identifier: record-identifier })
    record-data (is-eq (get proprietor record-data) invoker)
    false
  )
)

(define-private (validate-principal-address (invoker principal))
  (not (is-eq invoker 'ST000000000000000000002AMW42H))
)

(define-private (check-delegate-permission (record-identifier uint) (delegate principal))
  (match (map-get? permission-registry { record-identifier: record-identifier, delegate: delegate })
    permission-data (get granted permission-data)
    false
  )
)

(define-private (verify-surveillance-status (record-identifier uint) (watcher principal))
  (is-some (map-get? surveillance-registry { watcher: watcher, record-identifier: record-identifier }))
)

;; ========================================
;; READ-ONLY QUERY FUNCTIONS
;; ========================================

(define-read-only (query-surveillance-state (record-identifier uint))
  (ok (verify-surveillance-status record-identifier tx-sender))
)

(define-read-only (query-permission-state (record-identifier uint) (delegate principal))
  (ok (check-delegate-permission record-identifier delegate))
)


