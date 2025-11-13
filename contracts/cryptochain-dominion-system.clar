;; cryptochain-dominion-system

;; Map tracking authorization grants for entities
(define-map authorization-registry
  { vault-key: uint, granted-address: principal }
  { 
    active-status: bool,
    grantor-address: principal,
    grant-height: uint
  }
)

;; Map logging surveillance activities
(define-map surveillance-records
  { watcher-address: principal, vault-key: uint }
  {
    watch-start-height: uint,
    watch-update-height: uint
  }
)

;; Data map containing celestial entity registration details
(define-map entity-vault
  { vault-key: uint }
  {
    entity-label: (string-ascii 64),
    controlling-address: principal,
    mass-measurement: uint,
    registration-height: uint,
    spatial-region: (string-ascii 32),
    metadata-content: (string-ascii 128),
    classification-tags: (list 10 (string-ascii 32))
  }
)

;; Counter for generating unique identifiers
(define-data-var sequence-counter uint u0)

;; Contract deployer authority constant
(define-constant CONTRACT_AUTHORITY tx-sender)

;; Error constants for operation validation
(define-constant ERROR_VAULT_MISSING (err u401))
(define-constant ERROR_VAULT_DUPLICATE (err u402))
(define-constant ERROR_STRING_VIOLATION (err u403))
(define-constant ERROR_NUMERIC_VIOLATION (err u404))
(define-constant ERROR_AUTHORITY_REQUIRED (err u405))
(define-constant ERROR_REGION_VIOLATION (err u406))
(define-constant ERROR_ACTION_PROHIBITED (err u407))
(define-constant ERROR_PERMISSION_LACKING (err u408))
(define-constant ERROR_VERIFICATION_MISMATCH (err u409))
(define-constant ERROR_PRINCIPAL_MALFORMED (err u410))
(define-constant ERROR_WATCHER_DUPLICATE (err u411))
(define-constant ERROR_WATCHER_ABSENT (err u412))


;; Public function to update entity attributes
(define-public (update-entity-attributes (vkey uint) (new-label (string-ascii 64)) (new-mass uint) 
                                         (new-region (string-ascii 32)) (new-metadata (string-ascii 128)) 
                                         (new-tags (list 10 (string-ascii 32))))
  (let
    (
      (vault-data (unwrap! (map-get? entity-vault { vault-key: vkey }) ERROR_VAULT_MISSING))
    )
    (asserts! (vault-exists? vkey) ERROR_VAULT_MISSING)
    (asserts! (is-eq (get controlling-address vault-data) tx-sender) ERROR_AUTHORITY_REQUIRED)
    (asserts! (> (len new-label) u0) ERROR_STRING_VIOLATION)
    (asserts! (< (len new-label) u65) ERROR_STRING_VIOLATION)
    (asserts! (> new-mass u0) ERROR_NUMERIC_VIOLATION)
    (asserts! (< new-mass u1000000000) ERROR_NUMERIC_VIOLATION)
    (asserts! (> (len new-region) u0) ERROR_REGION_VIOLATION)
    (asserts! (< (len new-region) u33) ERROR_REGION_VIOLATION)
    (asserts! (> (len new-metadata) u0) ERROR_STRING_VIOLATION)
    (asserts! (< (len new-metadata) u129) ERROR_STRING_VIOLATION)
    (asserts! (validate-tag-collection? new-tags) ERROR_STRING_VIOLATION)

    (map-set entity-vault
      { vault-key: vkey }
      (merge vault-data { 
        entity-label: new-label, 
        mass-measurement: new-mass, 
        spatial-region: new-region, 
        metadata-content: new-metadata, 
        classification-tags: new-tags 
      })
    )
    (ok true)
  )
)

;; Public function to transfer control to new address
(define-public (transfer-entity-control (vkey uint) (recipient-address principal))
  (let
    (
      (vault-data (unwrap! (map-get? entity-vault { vault-key: vkey }) ERROR_VAULT_MISSING))
    )
    (asserts! (vault-exists? vkey) ERROR_VAULT_MISSING)
    (asserts! (verify-ownership? vkey tx-sender) ERROR_AUTHORITY_REQUIRED)
    (asserts! (not (is-eq recipient-address tx-sender)) ERROR_VERIFICATION_MISMATCH)
    (asserts! (validate-principal-format? recipient-address) ERROR_PRINCIPAL_MALFORMED)

    (map-set entity-vault
      { vault-key: vkey }
      (merge vault-data { controlling-address: recipient-address })
    )

    (map-set authorization-registry
      { vault-key: vkey, granted-address: recipient-address }
      {
        active-status: true,
        grantor-address: tx-sender,
        grant-height: block-height
      }
    )
    (ok true)
  )
)

;; Public function to remove authorization from address
(define-public (remove-authorization (vkey uint) (revoked-address principal))
  (let
    (
      (vault-data (unwrap! (map-get? entity-vault { vault-key: vkey }) ERROR_VAULT_MISSING))
      (auth-data (unwrap! (map-get? authorization-registry { vault-key: vkey, granted-address: revoked-address }) ERROR_AUTHORITY_REQUIRED))
    )
    (asserts! (vault-exists? vkey) ERROR_VAULT_MISSING)
    (asserts! (verify-ownership? vkey tx-sender) ERROR_AUTHORITY_REQUIRED)
    (asserts! (not (is-eq revoked-address tx-sender)) ERROR_VERIFICATION_MISMATCH)

    (map-delete authorization-registry { vault-key: vkey, granted-address: revoked-address })
    (if (surveillance-active? vkey revoked-address)
      (map-delete surveillance-records { watcher-address: revoked-address, vault-key: vkey })
      true
    )
    (ok true)
  )
)

;; Public function to perform data integrity validation
(define-public (perform-integrity-check (vkey uint))
  (let
    (
      (vault-data (unwrap! (map-get? entity-vault { vault-key: vkey }) ERROR_VAULT_MISSING))
      (owner-auth (map-get? authorization-registry { vault-key: vkey, granted-address: (get controlling-address vault-data) }))
    )
    (asserts! (vault-exists? vkey) ERROR_VAULT_MISSING)
    (asserts! (verify-ownership? vkey tx-sender) ERROR_AUTHORITY_REQUIRED)

    (asserts! (is-some owner-auth) ERROR_PERMISSION_LACKING)
    (asserts! (and (> (len (get entity-label vault-data)) u0) (< (len (get entity-label vault-data)) u65)) ERROR_STRING_VIOLATION)
    (asserts! (and (> (get mass-measurement vault-data) u0) (< (get mass-measurement vault-data) u1000000000)) ERROR_NUMERIC_VIOLATION)
    (asserts! (and (> (len (get spatial-region vault-data)) u0) (< (len (get spatial-region vault-data)) u33)) ERROR_REGION_VIOLATION)
    (asserts! (and (> (len (get metadata-content vault-data)) u0) (< (len (get metadata-content vault-data)) u129)) ERROR_STRING_VIOLATION)
    (asserts! (validate-tag-collection? (get classification-tags vault-data)) ERROR_STRING_VIOLATION)

    (ok true)
  )
)

;; Public function with computed verification protocol
(define-public (execute-verification-protocol (vkey uint) (verification-value uint) (operation-label (string-ascii 32)))
  (let
    (
      (vault-data (unwrap! (map-get? entity-vault { vault-key: vkey }) ERROR_VAULT_MISSING))
      (auth-data (unwrap! (map-get? authorization-registry { vault-key: vkey, granted-address: tx-sender }) ERROR_PERMISSION_LACKING))
      (computed-hash (+ vkey block-height (get mass-measurement vault-data)))
    )
    (asserts! (vault-exists? vkey) ERROR_VAULT_MISSING)
    (asserts! (verify-authorization? vkey tx-sender) ERROR_PERMISSION_LACKING)
    (asserts! (> (len operation-label) u0) ERROR_STRING_VIOLATION)
    (asserts! (< (len operation-label) u33) ERROR_STRING_VIOLATION)
    (asserts! (> verification-value u0) ERROR_VERIFICATION_MISMATCH)

    (asserts! (is-eq (mod computed-hash u1000) (mod verification-value u1000)) ERROR_VERIFICATION_MISMATCH)

    (map-set authorization-registry
      { vault-key: vkey, granted-address: tx-sender }
      (merge auth-data { grant-height: block-height })
    )

    (ok computed-hash)
  )
)

;; Public function to record audit trail entry
(define-public (record-audit-trail (vkey uint) (event-type (string-ascii 32)) (event-details (string-ascii 96)))
  (let
    (
      (vault-data (unwrap! (map-get? entity-vault { vault-key: vkey }) ERROR_VAULT_MISSING))
    )
    (asserts! (vault-exists? vkey) ERROR_VAULT_MISSING)
    (asserts! (verify-authorization? vkey tx-sender) ERROR_PERMISSION_LACKING)
    (asserts! (> (len event-type) u0) ERROR_STRING_VIOLATION)
    (asserts! (< (len event-type) u33) ERROR_STRING_VIOLATION)
    (asserts! (> (len event-details) u0) ERROR_STRING_VIOLATION)
    (asserts! (< (len event-details) u97) ERROR_STRING_VIOLATION)

    (map-set authorization-registry
      { vault-key: vkey, granted-address: tx-sender }
      { 
        active-status: true,
        grantor-address: tx-sender,
        grant-height: block-height
      }
    )

    (ok block-height)
  )
)

;; Public function for administrative control transfer
(define-public (execute-administrative-transfer (vkey uint) (successor-address principal) (justification (string-ascii 64)))
  (let
    (
      (vault-data (unwrap! (map-get? entity-vault { vault-key: vkey }) ERROR_VAULT_MISSING))
    )
    (asserts! (is-eq tx-sender CONTRACT_AUTHORITY) ERROR_AUTHORITY_REQUIRED)
    (asserts! (vault-exists? vkey) ERROR_VAULT_MISSING)
    (asserts! (validate-principal-format? successor-address) ERROR_PRINCIPAL_MALFORMED)
    (asserts! (> (len justification) u0) ERROR_STRING_VIOLATION)
    (asserts! (< (len justification) u65) ERROR_STRING_VIOLATION)
    (asserts! (not (is-eq successor-address (get controlling-address vault-data))) ERROR_VERIFICATION_MISMATCH)

    (map-set entity-vault
      { vault-key: vkey }
      (merge vault-data { controlling-address: successor-address })
    )

    (map-set authorization-registry
      { vault-key: vkey, granted-address: successor-address }
      {
        active-status: true,
        grantor-address: CONTRACT_AUTHORITY,
        grant-height: block-height
      }
    )
    (ok true)
  )
)

;; Read-only function to check vault existence
(define-private (vault-exists? (vkey uint))
  (is-some (map-get? entity-vault { vault-key: vkey }))
)

;; Read-only function to verify ownership
(define-private (verify-ownership? (vkey uint) (requester principal))
  (match (map-get? entity-vault { vault-key: vkey })
    vault-data (is-eq (get controlling-address vault-data) requester)
    false
  )
)

;; Read-only function to verify authorization
(define-private (verify-authorization? (vkey uint) (requester principal))
  (match (map-get? authorization-registry { vault-key: vkey, granted-address: requester })
    auth-data (get active-status auth-data)
    false
  )
)

;; Read-only function to check surveillance status
(define-private (surveillance-active? (vkey uint) (monitor principal))
  (is-some (map-get? surveillance-records { watcher-address: monitor, vault-key: vkey }))
)

;; Validation helper for single classification tag
(define-private (validate-single-tag? (tag-item (string-ascii 32)))
  (and 
    (> (len tag-item) u0)
    (< (len tag-item) u33)
  )
)

;; Validation helper for complete tag collection
(define-private (validate-tag-collection? (tag-set (list 10 (string-ascii 32))))
  (and
    (> (len tag-set) u0)
    (<= (len tag-set) u10)
    (is-eq (len (filter validate-single-tag? tag-set)) (len tag-set))
  )
)

;; Principal address format validator
(define-private (validate-principal-format? (target-principal principal))
  (not (is-eq target-principal 'ST000000000000000000002AMW42H))
)

;; Public function to register new celestial entity
(define-public (register-celestial-entity (label (string-ascii 64)) (mass uint) (region (string-ascii 32)) 
                                          (metadata (string-ascii 128)) (tags (list 10 (string-ascii 32))))
  (let
    (
      (next-vault-key (+ (var-get sequence-counter) u1))
    )
    (asserts! (> (len label) u0) ERROR_STRING_VIOLATION)
    (asserts! (< (len label) u65) ERROR_STRING_VIOLATION)
    (asserts! (> mass u0) ERROR_NUMERIC_VIOLATION)
    (asserts! (< mass u1000000000) ERROR_NUMERIC_VIOLATION)
    (asserts! (> (len region) u0) ERROR_REGION_VIOLATION)
    (asserts! (< (len region) u33) ERROR_REGION_VIOLATION)
    (asserts! (> (len metadata) u0) ERROR_STRING_VIOLATION)
    (asserts! (< (len metadata) u129) ERROR_STRING_VIOLATION)
    (asserts! (validate-tag-collection? tags) ERROR_STRING_VIOLATION)

    (map-insert entity-vault
      { vault-key: next-vault-key }
      {
        entity-label: label,
        controlling-address: tx-sender,
        mass-measurement: mass,
        registration-height: block-height,
        spatial-region: region,
        metadata-content: metadata,
        classification-tags: tags
      }
    )

    (map-insert authorization-registry
      { vault-key: next-vault-key, granted-address: tx-sender }
      { 
        active-status: true,
        grantor-address: tx-sender,
        grant-height: block-height
      }
    )
    (var-set sequence-counter next-vault-key)
    (ok next-vault-key)
  )
)


