;; Fork Detection System Smart Contract
;; A system to detect, track, and manage blockchain forks

;; Constants
(define-constant CONTRACT_OWNER tx-sender)
(define-constant ERR_UNAUTHORIZED (err u100))
(define-constant ERR_FORK_NOT_FOUND (err u101))
(define-constant ERR_INVALID_HEIGHT (err u102))
(define-constant ERR_FORK_ALREADY_EXISTS (err u103))
(define-constant ERR_INVALID_HASH (err u104))
(define-constant ERR_CHAIN_NOT_FOUND (err u105))
(define-constant ERR_ALREADY_RESOLVED (err u106))
(define-constant ERR_INVALID_DEPTH (err u107))
(define-constant ERR_INVALID_VALIDATOR (err u108))
(define-constant ERR_INVALID_WORK (err u109))
(define-constant ERR_OVERFLOW (err u110))

;; Data Variables
(define-data-var fork-counter uint u0)
(define-data-var max-fork-depth uint u100)
(define-data-var min-confirmations uint u6)

;; Fork status types
(define-constant STATUS_ACTIVE u1)
(define-constant STATUS_RESOLVED u2)
(define-constant STATUS_ORPHANED u3)

;; Maximum values for overflow protection
(define-constant MAX_WORK u340282366920938463463374607431768211455) ;; max uint

;; Data Maps

;; Store fork information
(define-map forks
    uint
    {
        fork-height: uint,
        parent-hash: (buff 32),
        fork-hash-a: (buff 32),
        fork-hash-b: (buff 32),
        detected-at: uint,
        status: uint,
        winning-chain: (optional (buff 32)),
        reporter: principal
    }
)

;; Track chain extensions after fork
(define-map chain-extensions
    {fork-id: uint, chain-hash: (buff 32)}
    {
        current-height: uint,
        total-work: uint,
        last-updated: uint
    }
)

;; Track block hashes at specific heights
(define-map block-registry
    uint
    (list 10 (buff 32))
)

;; Track validators who reported forks
(define-map validator-reports
    {validator: principal, fork-id: uint}
    {
        timestamp: uint,
        chain-preference: (buff 32)
    }
)

;; Authorization map for validators
(define-map authorized-validators principal bool)

;; Fork resolution votes
(define-map fork-votes
    {fork-id: uint, voter: principal}
    {
        chain-hash: (buff 32),
        timestamp: uint
    }
)

;; Private Functions

;; Check if caller is contract owner
(define-private (is-contract-owner)
    (is-eq tx-sender CONTRACT_OWNER)
)

;; Check if caller is authorized validator
(define-private (is-authorized-validator (validator principal))
    (default-to false (map-get? authorized-validators validator))
)

;; Get current block height
(define-private (get-current-height)
    stacks-block-height
)

;; Calculate chain score based on height and work
(define-private (calculate-chain-score (height uint) (work uint))
    (+ (* height u1000) work)
)

;; Check if fork is still active
(define-private (is-fork-active (fork-id uint))
    (match (map-get? forks fork-id)
        fork-data (is-eq (get status fork-data) STATUS_ACTIVE)
        false
    )
)

;; Validate principal is not contract or standard principal
(define-private (is-valid-principal (principal-to-check principal))
    (and
        (not (is-eq principal-to-check CONTRACT_OWNER))
        (not (is-eq principal-to-check (as-contract tx-sender)))
    )
)

;; Validate hash is not empty
(define-private (is-valid-hash (hash (buff 32)))
    (not (is-eq hash 0x0000000000000000000000000000000000000000000000000000000000000000))
)

;; Safe addition with overflow check
(define-private (safe-add (a uint) (b uint))
    (let ((result (+ a b)))
        (if (< result a)
            none
            (some result)
        )
    )
)

;; Public Functions

;; Initialize contract and set up first validator
(define-public (initialize)
    (begin
        (asserts! (is-contract-owner) ERR_UNAUTHORIZED)
        (ok (map-set authorized-validators CONTRACT_OWNER true))
    )
)

;; Add authorized validator
(define-public (add-validator (validator principal))
    (begin
        (asserts! (is-contract-owner) ERR_UNAUTHORIZED)
        ;; Validate the validator principal
        (asserts! (is-valid-principal validator) ERR_INVALID_VALIDATOR)
        (ok (map-set authorized-validators validator true))
    )
)

;; Remove validator authorization
(define-public (remove-validator (validator principal))
    (begin
        (asserts! (is-contract-owner) ERR_UNAUTHORIZED)
        ;; Validate the validator principal
        (asserts! (is-valid-principal validator) ERR_INVALID_VALIDATOR)
        ;; Prevent removing contract owner
        (asserts! (not (is-eq validator CONTRACT_OWNER)) ERR_UNAUTHORIZED)
        (ok (map-delete authorized-validators validator))
    )
)

;; Report a detected fork
(define-public (report-fork 
    (fork-height uint)
    (parent-hash (buff 32))
    (fork-hash-a (buff 32))
    (fork-hash-b (buff 32))
)
    (let
        (
            (current-height (get-current-height))
            (new-fork-id (+ (var-get fork-counter) u1))
        )
        (asserts! (is-authorized-validator tx-sender) ERR_UNAUTHORIZED)
        (asserts! (<= fork-height current-height) ERR_INVALID_HEIGHT)
        (asserts! (not (is-eq fork-hash-a fork-hash-b)) ERR_INVALID_HASH)
        
        ;; Validate all hashes are not empty
        (asserts! (is-valid-hash parent-hash) ERR_INVALID_HASH)
        (asserts! (is-valid-hash fork-hash-a) ERR_INVALID_HASH)
        (asserts! (is-valid-hash fork-hash-b) ERR_INVALID_HASH)
        
        ;; Create fork record
        (map-set forks new-fork-id {
            fork-height: fork-height,
            parent-hash: parent-hash,
            fork-hash-a: fork-hash-a,
            fork-hash-b: fork-hash-b,
            detected-at: current-height,
            status: STATUS_ACTIVE,
            winning-chain: none,
            reporter: tx-sender
        })
        
        ;; Initialize chain extensions
        (map-set chain-extensions 
            {fork-id: new-fork-id, chain-hash: fork-hash-a}
            {current-height: fork-height, total-work: u0, last-updated: current-height}
        )
        (map-set chain-extensions 
            {fork-id: new-fork-id, chain-hash: fork-hash-b}
            {current-height: fork-height, total-work: u0, last-updated: current-height}
        )
        
        ;; Record validator report
        (map-set validator-reports
            {validator: tx-sender, fork-id: new-fork-id}
            {timestamp: current-height, chain-preference: fork-hash-a}
        )
        
        (var-set fork-counter new-fork-id)
        (ok new-fork-id)
    )
)

;; Update chain extension after fork
(define-public (update-chain-extension
    (fork-id uint)
    (chain-hash (buff 32))
    (new-height uint)
    (additional-work uint)
)
    (let
        (
            (current-height (get-current-height))
            (extension-key {fork-id: fork-id, chain-hash: chain-hash})
            (existing-extension (map-get? chain-extensions extension-key))
        )
        (asserts! (is-authorized-validator tx-sender) ERR_UNAUTHORIZED)
        (asserts! (is-fork-active fork-id) ERR_FORK_NOT_FOUND)
        (asserts! (is-some existing-extension) ERR_CHAIN_NOT_FOUND)
        
        ;; Validate hash
        (asserts! (is-valid-hash chain-hash) ERR_INVALID_HASH)
        
        ;; Validate work value is reasonable
        (asserts! (<= additional-work MAX_WORK) ERR_INVALID_WORK)
        
        (let
            (
                (extension-data (unwrap! existing-extension ERR_CHAIN_NOT_FOUND))
                (old-height (get current-height extension-data))
                (old-work (get total-work extension-data))
                (new-work (unwrap! (safe-add old-work additional-work) ERR_OVERFLOW))
            )
            (asserts! (> new-height old-height) ERR_INVALID_HEIGHT)
            
            (ok (map-set chain-extensions extension-key {
                current-height: new-height,
                total-work: new-work,
                last-updated: current-height
            }))
        )
    )
)

;; Vote for preferred chain in a fork
(define-public (vote-for-chain
    (fork-id uint)
    (preferred-chain (buff 32))
)
    (let
        (
            (current-height (get-current-height))
            (fork-data (unwrap! (map-get? forks fork-id) ERR_FORK_NOT_FOUND))
        )
        (asserts! (is-authorized-validator tx-sender) ERR_UNAUTHORIZED)
        (asserts! (is-fork-active fork-id) ERR_FORK_NOT_FOUND)
        
        ;; Validate hash
        (asserts! (is-valid-hash preferred-chain) ERR_INVALID_HASH)
        
        ;; Verify preferred chain is one of the fork chains
        (asserts! 
            (or 
                (is-eq preferred-chain (get fork-hash-a fork-data))
                (is-eq preferred-chain (get fork-hash-b fork-data))
            )
            ERR_INVALID_HASH
        )
        
        (ok (map-set fork-votes
            {fork-id: fork-id, voter: tx-sender}
            {chain-hash: preferred-chain, timestamp: current-height}
        ))
    )
)

;; Resolve fork by selecting winning chain
(define-public (resolve-fork
    (fork-id uint)
    (winning-chain (buff 32))
)
    (let
        (
            (fork-data (unwrap! (map-get? forks fork-id) ERR_FORK_NOT_FOUND))
            (current-height (get-current-height))
        )
        (asserts! (is-authorized-validator tx-sender) ERR_UNAUTHORIZED)
        (asserts! (is-eq (get status fork-data) STATUS_ACTIVE) ERR_ALREADY_RESOLVED)
        
        ;; Validate hash
        (asserts! (is-valid-hash winning-chain) ERR_INVALID_HASH)
        
        ;; Verify winning chain is one of the fork chains
        (asserts! 
            (or 
                (is-eq winning-chain (get fork-hash-a fork-data))
                (is-eq winning-chain (get fork-hash-b fork-data))
            )
            ERR_INVALID_HASH
        )
        
        ;; Check if enough confirmations have passed
        (asserts! 
            (>= (- current-height (get detected-at fork-data)) (var-get min-confirmations))
            ERR_INVALID_HEIGHT
        )
        
        (ok (map-set forks fork-id 
            (merge fork-data {
                status: STATUS_RESOLVED,
                winning-chain: (some winning-chain)
            })
        ))
    )
)

;; Mark fork as orphaned
(define-public (mark-fork-orphaned (fork-id uint))
    (let
        (
            (fork-data (unwrap! (map-get? forks fork-id) ERR_FORK_NOT_FOUND))
        )
        (asserts! (is-contract-owner) ERR_UNAUTHORIZED)
        (asserts! (is-eq (get status fork-data) STATUS_ACTIVE) ERR_ALREADY_RESOLVED)
        
        (ok (map-set forks fork-id 
            (merge fork-data {status: STATUS_ORPHANED})
        ))
    )
)

;; Update configuration
(define-public (update-max-fork-depth (new-depth uint))
    (begin
        (asserts! (is-contract-owner) ERR_UNAUTHORIZED)
        (asserts! (> new-depth u0) ERR_INVALID_DEPTH)
        (ok (var-set max-fork-depth new-depth))
    )
)

(define-public (update-min-confirmations (new-confirmations uint))
    (begin
        (asserts! (is-contract-owner) ERR_UNAUTHORIZED)
        (asserts! (> new-confirmations u0) ERR_INVALID_DEPTH)
        (ok (var-set min-confirmations new-confirmations))
    )
)

;; Read-only Functions

;; Get fork details
(define-read-only (get-fork (fork-id uint))
    (ok (map-get? forks fork-id))
)

;; Get chain extension details
(define-read-only (get-chain-extension (fork-id uint) (chain-hash (buff 32)))
    (ok (map-get? chain-extensions {fork-id: fork-id, chain-hash: chain-hash}))
)

;; Get validator vote
(define-read-only (get-validator-vote (fork-id uint) (voter principal))
    (ok (map-get? fork-votes {fork-id: fork-id, voter: voter}))
)

;; Check if validator is authorized
(define-read-only (check-validator (validator principal))
    (ok (is-authorized-validator validator))
)

;; Get current fork count
(define-read-only (get-fork-count)
    (ok (var-get fork-counter))
)

;; Get configuration
(define-read-only (get-config)
    (ok {
        max-fork-depth: (var-get max-fork-depth),
        min-confirmations: (var-get min-confirmations),
        current-height: stacks-block-height
    })
)

;; Get fork status
(define-read-only (get-fork-status (fork-id uint))
    (match (map-get? forks fork-id)
        fork-data (ok (get status fork-data))
        ERR_FORK_NOT_FOUND
    )
)

;; Check if fork is resolved
(define-read-only (is-fork-resolved (fork-id uint))
    (match (map-get? forks fork-id)
        fork-data (ok (is-eq (get status fork-data) STATUS_RESOLVED))
        ERR_FORK_NOT_FOUND
    )
)

;; Get validator report for a fork
(define-read-only (get-validator-report (validator principal) (fork-id uint))
    (ok (map-get? validator-reports {validator: validator, fork-id: fork-id}))
)