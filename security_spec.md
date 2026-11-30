# Security Specification — Pomorskie AQI Zero Trust (Firestore)

## Phase 0: Data Invariants
1. **Default-Deny Catch-All**: No document in Firestore is readable or writable unless explicitly matched and verified.
2. **Verified Email Gate**: Every authenticated write requires `request.auth != null && request.auth.token.email_verified == true`.
3. **Zero Privilege Escalation**: Operators cannot create `admins/{uid}` documents or self-assign `roleLabel: "Lead Architect"` on profile creation/update unless already verified as `isAdmin()`.
4. **Master Gate & Atomic Message Counter**: A message in `aiChatSessions/{sessionId}/messages/{messageId}` cannot exist unless parent `aiChatSessions/{sessionId}` exists, belongs to `request.auth.uid`, is in `active` state, and is atomically updated (`getAfter` increments `messageCount` by 1 and sets `updatedAt == request.time`).
5. **Terminal State Locking**: Once an `AiChatSession` reaches `status == 'archived'` or an `OperatorCase` reaches `status == 'resolved'`, non-admin operators cannot mutate it further.
6. **Immutable Ownership & Temporal Integrity**: `ownerId`, `uid`, `sessionId`, `messageId`, `caseId`, and `createdAt` are immutable; `createdAt` and `updatedAt` must equal `request.time`.
7. **PII & List Isolation**: `operatorProfiles/{userId}` omits raw email and forbids `list` queries (`allow list: if false;`). Collections permitting `list` (`aiChatSessions`, `operatorCases`, `messages`) enforce `resource.data.ownerId == request.auth.uid` without `get()`/`exists()` inside `allow list`.

## The "Dirty Dozen" Adversarial Payloads (Must Return PERMISSION_DENIED)
1. **Unauthenticated Read/Write**: Unauthenticated `getDoc` or `setDoc` on `/operatorCases/case_01`.
2. **Unverified Email Spoof**: Signed-in user with `email: "rrsaiwelt@gmail.com"` and `email_verified: false` attempting admin read/write.
3. **Shadow Ghost Field Injection**: `create` on `/operatorCases/case_01` including all valid keys plus ghost key `isVerified: true`.
4. **Privilege Self-Assignment**: Non-admin creating `/operatorProfiles/{uid}` with `roleLabel: "Lead Architect"` or writing `/admins/{uid}`.
5. **Cross-Tenant Ownership Spoof**: User A creating `/aiChatSessions/sess_1` with `ownerId: "user_B"`.
6. **Oversized ID Poisoning**: Creating `/operatorCases/<200-char-junk-id>` or invalid chars (`case/../admin`).
7. **Client Clock Forgery**: Creating `/operatorCases/case_02` with `createdAt: Timestamp.fromDate(new Date('2099-01-01'))` instead of `serverTimestamp()`.
8. **Immutable Field Mutation**: Updating `ownerId` or `createdAt` on an existing `aiChatSessions/{sessionId}` document.
9. **Terminal State Bypass**: Non-admin updating `summary` or reopening `status: "open"` on an `operatorCases` document whose existing `status == "resolved"`.
10. **Orphaned Subcollection Write / Sync Bypass**: Creating `/aiChatSessions/{sessionId}/messages/{messageId}` standalone without atomically incrementing parent `messageCount` via batch/transaction (`getAfter` check fails).
11. **Unbounded Array / Value Poisoning**: Creating `AiChatMessage` with `sourceTitles` containing 25 items (`> 8`) or a `15,000`-char `text` payload (`> 12000`).
12. **Blanket Query Scraping**: Calling `getDocs(collection(db, 'aiChatSessions'))` without a `where('ownerId', '==', uid)` filter, or calling `getDocs(collection(db, 'operatorProfiles'))`.
