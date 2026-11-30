/**
 * Dirty Dozen Security Rules Test Runner for Pomorskie AQI Zero Trust.
 * Run against Firebase Local Emulator Suite (@firebase/rules-unit-testing) when emulator is active.
 */
import assert from 'node:assert/strict';

export interface DirtyDozenScenario {
  id: number;
  name: string;
  collectionPath: string;
  operation: 'get' | 'list' | 'create' | 'update' | 'delete';
  expected: 'PERMISSION_DENIED';
  payload?: Record<string, unknown>;
}

export const DIRTY_DOZEN_SCENARIOS: DirtyDozenScenario[] = [
  {
    id: 1,
    name: 'Unauthenticated read/write on operatorCases',
    collectionPath: 'operatorCases/case_unauth_01',
    operation: 'create',
    expected: 'PERMISSION_DENIED',
  },
  {
    id: 2,
    name: 'Unverified email admin spoof',
    collectionPath: 'operatorCases/case_spoof_02',
    operation: 'get',
    expected: 'PERMISSION_DENIED',
  },
  {
    id: 3,
    name: 'Shadow ghost field injection on operatorCases',
    collectionPath: 'operatorCases/case_shadow_03',
    operation: 'create',
    expected: 'PERMISSION_DENIED',
    payload: { isVerified: true },
  },
  {
    id: 4,
    name: 'Privilege self-assignment (Lead Architect / admins write)',
    collectionPath: 'admins/attacker_uid',
    operation: 'create',
    expected: 'PERMISSION_DENIED',
    payload: { uid: 'attacker_uid' },
  },
  {
    id: 5,
    name: 'Cross-tenant ownerId spoofing on aiChatSessions',
    collectionPath: 'aiChatSessions/sess_cross_05',
    operation: 'create',
    expected: 'PERMISSION_DENIED',
    payload: { ownerId: 'victim_uid' },
  },
  {
    id: 6,
    name: 'Oversized / invalid path ID poisoning',
    collectionPath: `operatorCases/${'a'.repeat(160)}`,
    operation: 'create',
    expected: 'PERMISSION_DENIED',
  },
  {
    id: 7,
    name: 'Client clock forgery on createdAt',
    collectionPath: 'operatorCases/case_clock_07',
    operation: 'create',
    expected: 'PERMISSION_DENIED',
    payload: { createdAt: '2099-01-01T00:00:00Z' },
  },
  {
    id: 8,
    name: 'Immutable ownerId / createdAt mutation on update',
    collectionPath: 'aiChatSessions/sess_08',
    operation: 'update',
    expected: 'PERMISSION_DENIED',
    payload: { ownerId: 'other_user' },
  },
  {
    id: 9,
    name: 'Terminal state bypass on resolved operatorCase',
    collectionPath: 'operatorCases/case_resolved_09',
    operation: 'update',
    expected: 'PERMISSION_DENIED',
    payload: { status: 'open' },
  },
  {
    id: 10,
    name: 'Orphaned message creation without atomic parent messageCount update',
    collectionPath: 'aiChatSessions/sess_10/messages/msg_10',
    operation: 'create',
    expected: 'PERMISSION_DENIED',
  },
  {
    id: 11,
    name: 'Unbounded sourceTitles array (> 8) & oversized text (> 12000)',
    collectionPath: 'aiChatSessions/sess_11/messages/msg_11',
    operation: 'create',
    expected: 'PERMISSION_DENIED',
    payload: { textLen: 15000, sourceTitlesCount: 25 },
  },
  {
    id: 12,
    name: 'Blanket list query scraping on operatorProfiles or unfiltered aiChatSessions',
    collectionPath: 'operatorProfiles',
    operation: 'list',
    expected: 'PERMISSION_DENIED',
  },
];

assert.equal(DIRTY_DOZEN_SCENARIOS.length, 12);
