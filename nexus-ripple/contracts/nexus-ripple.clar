;; NexusRipple - Decentralized Identity Verification System
;; A privacy-preserving credential management platform

;; Constants
(define-constant contract-owner tx-sender)
(define-constant err-owner-only (err u100))
(define-constant err-not-found (err u101))
(define-constant err-already-exists (err u102))
(define-constant err-unauthorized (err u103))
(define-constant err-invalid-credential (err u104))
(define-constant err-expired (err u105))

;; Data Variables
(define-data-var credential-id-nonce uint u0)
(define-data-var verification-fee uint u1000000) ;; 1 STX in microSTX

;; Data Maps

;; User Identity Registry
(define-map user-identities
    principal
    {
        did: (string-ascii 128),
        reputation-score: uint,
        total-verifications: uint,
        created-at: uint,
        is-active: bool
    }
)

;; Credential Storage
(define-map credentials
    uint
    {
        issuer: principal,
        subject: principal,
        credential-type: (string-ascii 64),
        credential-hash: (buff 32),
        issued-at: uint,
        expires-at: uint,
        is-revoked: bool
    }
)

;; User Credentials Mapping
(define-map user-credentials
    principal
    (list 100 uint)
)

;; Verification Requests
(define-map verification-requests
    uint
    {
        verifier: principal,
        subject: principal,
        credential-id: uint,
        requested-at: uint,
        status: (string-ascii 20),
        zk-proof-hash: (optional (buff 32))
    }
)

;; Trusted Issuers
(define-map trusted-issuers
    principal
    {
        name: (string-ascii 128),
        approved-at: uint,
        is-active: bool
    }
)

;; Read-only Functions

(define-read-only (get-user-identity (user principal))
    (map-get? user-identities user)
)

(define-read-only (get-credential (credential-id uint))
    (map-get? credentials credential-id)
)

(define-read-only (get-user-credentials (user principal))
    (default-to (list) (map-get? user-credentials user))
)

(define-read-only (get-verification-request (request-id uint))
    (map-get? verification-requests request-id)
)

(define-read-only (is-trusted-issuer (issuer principal))
    (match (map-get? trusted-issuers issuer)
        issuer-data (get is-active issuer-data)
        false
    )
)

(define-read-only (get-reputation-score (user principal))
    (match (get-user-identity user)
        identity (ok (get reputation-score identity))
        err-not-found
    )
)

(define-read-only (get-verification-fee)
    (ok (var-get verification-fee))
)

;; Public Functions

;; Register a new user identity
(define-public (register-identity (did (string-ascii 128)))
    (let
        (
            (caller tx-sender)
        )
        (asserts! (is-none (map-get? user-identities caller)) err-already-exists)
        (ok (map-set user-identities caller {
            did: did,
            reputation-score: u0,
            total-verifications: u0,
            created-at: block-height,
            is-active: true
        }))
    )
)

;; Issue a credential (only trusted issuers)
(define-public (issue-credential 
    (subject principal)
    (credential-type (string-ascii 64))
    (credential-hash (buff 32))
    (expires-at uint))
    (let
        (
            (caller tx-sender)
            (new-credential-id (+ (var-get credential-id-nonce) u1))
        )
        (asserts! (is-trusted-issuer caller) err-unauthorized)
        (asserts! (is-some (get-user-identity subject)) err-not-found)
        
        ;; Store credential
        (map-set credentials new-credential-id {
            issuer: caller,
            subject: subject,
            credential-type: credential-type,
            credential-hash: credential-hash,
            issued-at: block-height,
            expires-at: expires-at,
            is-revoked: false
        })
        
        ;; Add to user's credentials list
        (let
            (
                (current-creds (default-to (list) (map-get? user-credentials subject)))
            )
            (map-set user-credentials subject 
                (unwrap! (as-max-len? (append current-creds new-credential-id) u100) err-invalid-credential))
        )
        
        ;; Increment nonce
        (var-set credential-id-nonce new-credential-id)
        
        (ok new-credential-id)
    )
)

;; Request verification with ZK proof
(define-public (request-verification 
    (subject principal)
    (credential-id uint)
    (zk-proof-hash (buff 32)))
    (let
        (
            (caller tx-sender)
            (credential (unwrap! (get-credential credential-id) err-not-found))
        )
        (asserts! (is-eq (get subject credential) subject) err-unauthorized)
        (asserts! (not (get is-revoked credential)) err-invalid-credential)
        (asserts! (>= (get expires-at credential) block-height) err-expired)
        
        ;; Update subject's reputation
        (match (get-user-identity subject)
            identity (map-set user-identities subject 
                (merge identity {
                    reputation-score: (+ (get reputation-score identity) u10),
                    total-verifications: (+ (get total-verifications identity) u1)
                }))
            false
        )
        
        (ok true)
    )
)

;; Revoke a credential (issuer only)
(define-public (revoke-credential (credential-id uint))
    (let
        (
            (caller tx-sender)
            (credential (unwrap! (get-credential credential-id) err-not-found))
        )
        (asserts! (is-eq (get issuer credential) caller) err-unauthorized)
        
        (ok (map-set credentials credential-id 
            (merge credential { is-revoked: true })))
    )
)

;; Update user status
(define-public (update-user-status (user principal) (is-active bool))
    (let
        (
            (caller tx-sender)
            (identity (unwrap! (get-user-identity user) err-not-found))
        )
        (asserts! (is-eq caller contract-owner) err-owner-only)
        
        (ok (map-set user-identities user 
            (merge identity { is-active: is-active })))
    )
)

;; Admin Functions

;; Add trusted issuer
(define-public (add-trusted-issuer (issuer principal) (name (string-ascii 128)))
    (begin
        (asserts! (is-eq tx-sender contract-owner) err-owner-only)
        (ok (map-set trusted-issuers issuer {
            name: name,
            approved-at: block-height,
            is-active: true
        }))
    )
)

;; Remove trusted issuer
(define-public (remove-trusted-issuer (issuer principal))
    (let
        (
            (issuer-data (unwrap! (map-get? trusted-issuers issuer) err-not-found))
        )
        (asserts! (is-eq tx-sender contract-owner) err-owner-only)
        (ok (map-set trusted-issuers issuer 
            (merge issuer-data { is-active: false })))
    )
)

;; Update verification fee
(define-public (set-verification-fee (new-fee uint))
    (begin
        (asserts! (is-eq tx-sender contract-owner) err-owner-only)
        (ok (var-set verification-fee new-fee))
    )
)

;; Initialize contract with owner as first trusted issuer
(begin
    (map-set trusted-issuers contract-owner {
        name: "NexusRipple Core",
        approved-at: block-height,
        is-active: true
    })
)