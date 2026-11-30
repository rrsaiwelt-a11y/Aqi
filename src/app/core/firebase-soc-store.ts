import { isPlatformBrowser } from '@angular/common';
import { Injectable, PLATFORM_ID, computed, inject, signal } from '@angular/core';
import type { User } from 'firebase/auth';
import type { Unsubscribe } from 'firebase/firestore';
import {
  AiMessageMode,
  AiModelOption,
  AiPersonaOption,
  BLUEPRINT_LIMITS,
  clampText,
  sanitizeFirestoreId,
  sanitizeSourceTitles,
  sanitizeStationCode,
} from './ai-persistence-helpers';
import {
  FirebaseRuntimeHandles,
  OperationType,
  getFirebaseRuntimeHandles,
  handleFirestoreError,
  validateFirestoreConnection,
} from './firebase-client';

export interface PersistedAiSession {
  sessionId: string;
  ownerId: string;
  title: string;
  persona: AiPersonaOption;
  model: AiModelOption;
  messageCount: number;
  status: 'active' | 'archived';
  updatedAtLabel: string;
}

export interface PersistedAiMessage {
  messageId: string;
  sessionId: string;
  ownerId: string;
  role: 'user' | 'assistant';
  mode: AiMessageMode;
  text: string;
  modelUsed: string;
  sourceTitles: string[];
  createdAtLabel: string;
}

export interface PersistedOperatorCase {
  caseId: string;
  ownerId: string;
  stationCode: string;
  category: 'spoofing_rca' | 'mtls_rotation' | 'aqi_exceedance' | 'three_d_inspection' | 'ai_finding';
  title: string;
  summary: string;
  severity: 'info' | 'warning' | 'critical';
  status: 'open' | 'resolved';
  updatedAtLabel: string;
}

function formatFirestoreTimestamp(value: unknown): string {
  if (
    value &&
    typeof value === 'object' &&
    'toDate' in value &&
    typeof (value as { toDate: () => Date }).toDate === 'function'
  ) {
    return (value as { toDate: () => Date }).toDate().toISOString().slice(0, 19).replace('T', ' ');
  }
  return 'przed chwilą';
}

@Injectable({ providedIn: 'root' })
export class FirebaseSocStore {
  private readonly platformId = inject(PLATFORM_ID);
  private handles: FirebaseRuntimeHandles | null = null;
  private sessionsUnsub: Unsubscribe | null = null;
  private messagesUnsub: Unsubscribe | null = null;
  private casesUnsub: Unsubscribe | null = null;

  readonly authReady = signal<boolean>(false);
  readonly authBusy = signal<boolean>(false);
  readonly firestoreStatus = signal<'checking' | 'online' | 'offline'>('checking');
  readonly currentUser = signal<User | null>(null);
  readonly authError = signal<string | null>(null);

  readonly sessions = signal<PersistedAiSession[]>([]);
  readonly activeSessionId = signal<string | null>(null);
  readonly activeSessionMessages = signal<PersistedAiMessage[]>([]);
  readonly operatorCases = signal<PersistedOperatorCase[]>([]);

  readonly isSignedIn = computed(() => this.currentUser() !== null);
  readonly operatorName = computed(
    () => this.currentUser()?.displayName || this.currentUser()?.email || 'Gość (lokalna sesja)'
  );
  readonly activeSession = computed(() => {
    const id = this.activeSessionId();
    return this.sessions().find((s) => s.sessionId === id) ?? null;
  });

  constructor() {
    if (isPlatformBrowser(this.platformId)) {
      void this.initializeBrowserAuth();
    } else {
      this.authReady.set(true);
      this.firestoreStatus.set('online');
    }
  }

  private async initializeBrowserAuth(): Promise<void> {
    try {
      const handles = await getFirebaseRuntimeHandles();
      this.handles = handles;
      void validateFirestoreConnection(handles).then((state) => {
        this.firestoreStatus.set(state);
      });

      handles.authSdk.onAuthStateChanged(handles.auth, (user) => {
        this.currentUser.set(user);
        this.authReady.set(true);
        this.authError.set(null);
        this.teardownListeners();

        if (user && user.emailVerified) {
          void this.ensureOperatorProfile(user);
          this.subscribeOperatorSessions(user.uid);
          this.subscribeOperatorCases(user.uid);
        } else {
          this.sessions.set([]);
          this.activeSessionId.set(null);
          this.activeSessionMessages.set([]);
          this.operatorCases.set([]);
        }
      });
    } catch (err) {
      this.authReady.set(true);
      this.firestoreStatus.set('offline');
      this.authError.set(err instanceof Error ? err.message : 'Błąd inicjalizacji Firebase.');
    }
  }

  private teardownListeners(): void {
    this.sessionsUnsub?.();
    this.sessionsUnsub = null;
    this.messagesUnsub?.();
    this.messagesUnsub = null;
    this.casesUnsub?.();
    this.casesUnsub = null;
  }

  async signInWithGoogle(): Promise<void> {
    if (!isPlatformBrowser(this.platformId)) return;
    this.authBusy.set(true);
    this.authError.set(null);
    try {
      const handles = this.handles ?? (await getFirebaseRuntimeHandles());
      this.handles = handles;
      await handles.authSdk.signInWithPopup(handles.auth, handles.googleProvider);
    } catch (err) {
      const message = err instanceof Error ? err.message : String(err);
      if (!message.includes('popup-closed-by-user')) {
        this.authError.set(`Logowanie Google nie powiodło się: ${message}`);
      }
    } finally {
      this.authBusy.set(false);
    }
  }

  async signOutOperator(): Promise<void> {
    if (!this.handles) return;
    this.authBusy.set(true);
    try {
      this.teardownListeners();
      await this.handles.authSdk.signOut(this.handles.auth);
    } catch (err) {
      this.authError.set(err instanceof Error ? err.message : String(err));
    } finally {
      this.authBusy.set(false);
    }
  }

  private async ensureOperatorProfile(user: User): Promise<void> {
    if (!this.handles) return;
    const { db, auth, firestoreSdk } = this.handles;
    const path = `operatorProfiles/${user.uid}`;
    const ref = firestoreSdk.doc(db, 'operatorProfiles', user.uid);
    try {
      const snap = await firestoreSdk.getDoc(ref);
      const displayName = clampText(
        user.displayName || 'Operator SOC',
        1,
        BLUEPRINT_LIMITS.displayNameMaxLen,
        'Operator SOC'
      );
      if (!snap.exists()) {
        await firestoreSdk.setDoc(ref, {
          uid: sanitizeFirestoreId(user.uid, 'uid'),
          displayName,
          roleLabel: 'SOC Analyst',
          preferredModel: 'gemini-4-hydrogen',
          createdAt: firestoreSdk.serverTimestamp(),
          updatedAt: firestoreSdk.serverTimestamp(),
        });
      }
    } catch (err) {
      handleFirestoreError(err, OperationType.WRITE, path, auth);
    }
  }

  private subscribeOperatorSessions(uid: string): void {
    if (!this.handles) return;
    const { db, auth, firestoreSdk } = this.handles;
    const path = 'aiChatSessions';
    const q = firestoreSdk.query(
      firestoreSdk.collection(db, path),
      firestoreSdk.where('ownerId', '==', uid),
      firestoreSdk.orderBy('updatedAt', 'desc'),
      firestoreSdk.limit(15)
    );
    this.sessionsUnsub = firestoreSdk.onSnapshot(
      q,
      (snapshot) => {
        const list: PersistedAiSession[] = snapshot.docs.map((d) => {
          const data = d.data();
          return {
            sessionId: String(data['sessionId'] ?? d.id),
            ownerId: String(data['ownerId'] ?? uid),
            title: String(data['title'] ?? 'Sesja SOC'),
            persona: (data['persona'] as AiPersonaOption) ?? 'soc_architect',
            model: (data['model'] as AiModelOption) ?? 'gemini-4-hydrogen',
            messageCount: Number(data['messageCount'] ?? 0),
            status: data['status'] === 'archived' ? 'archived' : 'active',
            updatedAtLabel: formatFirestoreTimestamp(data['updatedAt']),
          };
        });
        this.sessions.set(list);
        const current = this.activeSessionId();
        if (current && !list.some((s) => s.sessionId === current)) {
          this.activeSessionId.set(null);
          this.activeSessionMessages.set([]);
        } else if (!current && list.length > 0) {
          const firstActive = list.find((s) => s.status === 'active') ?? list[0];
          this.selectSession(firstActive.sessionId);
        }
      },
      (err) => {
        handleFirestoreError(err, OperationType.LIST, path, auth);
      }
    );
  }

  selectSession(sessionId: string): void {
    if (!this.handles) return;
    const { db, auth, firestoreSdk } = this.handles;
    const user = this.currentUser();
    if (!user) return;
    this.activeSessionId.set(sessionId);
    this.messagesUnsub?.();

    const path = `aiChatSessions/${sessionId}/messages`;
    const q = firestoreSdk.query(
      firestoreSdk.collection(db, 'aiChatSessions', sessionId, 'messages'),
      firestoreSdk.where('ownerId', '==', user.uid),
      firestoreSdk.orderBy('createdAt', 'asc'),
      firestoreSdk.limit(100)
    );
    this.messagesUnsub = firestoreSdk.onSnapshot(
      q,
      (snapshot) => {
        const msgs: PersistedAiMessage[] = snapshot.docs.map((d) => {
          const data = d.data();
          return {
            messageId: String(data['messageId'] ?? d.id),
            sessionId: String(data['sessionId'] ?? sessionId),
            ownerId: String(data['ownerId'] ?? user.uid),
            role: data['role'] === 'assistant' ? 'assistant' : 'user',
            mode: (data['mode'] as AiMessageMode) ?? 'chat',
            text: String(data['text'] ?? ''),
            modelUsed: String(data['modelUsed'] ?? 'gemini-4-hydrogen'),
            sourceTitles: Array.isArray(data['sourceTitles'])
              ? data['sourceTitles'].map((t) => String(t))
              : [],
            createdAtLabel: formatFirestoreTimestamp(data['createdAt']),
          };
        });
        this.activeSessionMessages.set(msgs);
      },
      (err) => {
        handleFirestoreError(err, OperationType.LIST, path, auth);
      }
    );
  }

  async createChatSession(
    title: string,
    persona: AiPersonaOption,
    model: AiModelOption
  ): Promise<string | null> {
    if (!this.handles) return null;
    const { db, auth, firestoreSdk } = this.handles;
    const user = this.currentUser();
    if (!user || !user.emailVerified) return null;

    const sessionId = sanitizeFirestoreId(
      `sess_${Date.now().toString(36)}_${Math.random().toString(36).slice(2, 7)}`
    );
    const path = `aiChatSessions/${sessionId}`;
    try {
      await firestoreSdk.setDoc(firestoreSdk.doc(db, 'aiChatSessions', sessionId), {
        sessionId,
        ownerId: user.uid,
        title: clampText(title, 1, BLUEPRINT_LIMITS.sessionTitleMaxLen, 'Nowa sesja SOC AI'),
        persona,
        model,
        messageCount: 0,
        status: 'active',
        createdAt: firestoreSdk.serverTimestamp(),
        updatedAt: firestoreSdk.serverTimestamp(),
      });
      this.selectSession(sessionId);
      return sessionId;
    } catch (err) {
      handleFirestoreError(err, OperationType.CREATE, path, auth);
    }
  }

  async appendMessageAtomically(
    sessionId: string,
    params: {
      role: 'user' | 'assistant';
      mode: AiMessageMode;
      text: string;
      modelUsed: string;
      sourceTitles?: string[];
    }
  ): Promise<void> {
    if (!this.handles) return;
    const { db, auth, firestoreSdk } = this.handles;
    const user = this.currentUser();
    if (!user || !user.emailVerified) return;

    const cleanSessionId = sanitizeFirestoreId(sessionId);
    const messageId = sanitizeFirestoreId(
      `msg_${Date.now().toString(36)}_${Math.random().toString(36).slice(2, 7)}`
    );
    const path = `aiChatSessions/${cleanSessionId}/messages/${messageId}`;

    try {
      const batch = firestoreSdk.writeBatch(db);
      const sessionRef = firestoreSdk.doc(db, 'aiChatSessions', cleanSessionId);
      const msgRef = firestoreSdk.doc(db, 'aiChatSessions', cleanSessionId, 'messages', messageId);

      batch.set(msgRef, {
        messageId,
        sessionId: cleanSessionId,
        ownerId: user.uid,
        role: params.role,
        mode: params.mode,
        text: clampText(params.text, 1, BLUEPRINT_LIMITS.messageTextMaxLen, '—'),
        modelUsed: clampText(
          params.modelUsed,
          1,
          BLUEPRINT_LIMITS.modelUsedMaxLen,
          'gemini-4-hydrogen'
        ),
        sourceTitles: sanitizeSourceTitles(params.sourceTitles ?? []),
        createdAt: firestoreSdk.serverTimestamp(),
      });

      batch.update(sessionRef, {
        messageCount: firestoreSdk.increment(1),
        updatedAt: firestoreSdk.serverTimestamp(),
      });

      await batch.commit();
    } catch (err) {
      handleFirestoreError(err, OperationType.WRITE, path, auth);
    }
  }

  async archiveChatSession(sessionId: string): Promise<void> {
    if (!this.handles) return;
    const { db, auth, firestoreSdk } = this.handles;
    const cleanId = sanitizeFirestoreId(sessionId);
    const path = `aiChatSessions/${cleanId}`;
    try {
      await firestoreSdk.updateDoc(firestoreSdk.doc(db, 'aiChatSessions', cleanId), {
        status: 'archived',
        updatedAt: firestoreSdk.serverTimestamp(),
      });
    } catch (err) {
      handleFirestoreError(err, OperationType.UPDATE, path, auth);
    }
  }

  private subscribeOperatorCases(uid: string): void {
    if (!this.handles) return;
    const { db, auth, firestoreSdk } = this.handles;
    const path = 'operatorCases';
    const q = firestoreSdk.query(
      firestoreSdk.collection(db, path),
      firestoreSdk.where('ownerId', '==', uid),
      firestoreSdk.orderBy('updatedAt', 'desc'),
      firestoreSdk.limit(20)
    );
    this.casesUnsub = firestoreSdk.onSnapshot(
      q,
      (snapshot) => {
        const list: PersistedOperatorCase[] = snapshot.docs.map((d) => {
          const data = d.data();
          return {
            caseId: String(data['caseId'] ?? d.id),
            ownerId: String(data['ownerId'] ?? uid),
            stationCode: String(data['stationCode'] ?? 'aq-ustka-001'),
            category:
              (data['category'] as PersistedOperatorCase['category']) ?? 'ai_finding',
            title: String(data['title'] ?? 'Raport SOC'),
            summary: String(data['summary'] ?? ''),
            severity: (data['severity'] as PersistedOperatorCase['severity']) ?? 'info',
            status: data['status'] === 'resolved' ? 'resolved' : 'open',
            updatedAtLabel: formatFirestoreTimestamp(data['updatedAt']),
          };
        });
        this.operatorCases.set(list);
      },
      (err) => {
        handleFirestoreError(err, OperationType.LIST, path, auth);
      }
    );
  }

  async saveOperatorCase(input: {
    stationCode: string;
    category: PersistedOperatorCase['category'];
    title: string;
    summary: string;
    severity: PersistedOperatorCase['severity'];
  }): Promise<string | null> {
    if (!this.handles) return null;
    const { db, auth, firestoreSdk } = this.handles;
    const user = this.currentUser();
    if (!user || !user.emailVerified) return null;

    const caseId = sanitizeFirestoreId(
      `case_${Date.now().toString(36)}_${Math.random().toString(36).slice(2, 6)}`
    );
    const path = `operatorCases/${caseId}`;
    try {
      await firestoreSdk.setDoc(firestoreSdk.doc(db, 'operatorCases', caseId), {
        caseId,
        ownerId: user.uid,
        stationCode: sanitizeStationCode(input.stationCode),
        category: input.category,
        title: clampText(input.title, 3, BLUEPRINT_LIMITS.caseTitleMaxLen, 'Raport Zero Trust SOC'),
        summary: clampText(input.summary, 3, BLUEPRINT_LIMITS.caseSummaryMaxLen, 'Brak opisu'),
        severity: input.severity,
        status: 'open',
        createdAt: firestoreSdk.serverTimestamp(),
        updatedAt: firestoreSdk.serverTimestamp(),
      });
      return caseId;
    } catch (err) {
      handleFirestoreError(err, OperationType.CREATE, path, auth);
    }
  }

  async resolveOperatorCase(caseId: string): Promise<void> {
    if (!this.handles) return;
    const { db, auth, firestoreSdk } = this.handles;
    const cleanId = sanitizeFirestoreId(caseId);
    const path = `operatorCases/${cleanId}`;
    try {
      await firestoreSdk.updateDoc(firestoreSdk.doc(db, 'operatorCases', cleanId), {
        status: 'resolved',
        updatedAt: firestoreSdk.serverTimestamp(),
      });
    } catch (err) {
      handleFirestoreError(err, OperationType.UPDATE, path, auth);
    }
  }

  async deleteOperatorCase(caseId: string): Promise<void> {
    if (!this.handles) return;
    const { db, auth, firestoreSdk } = this.handles;
    const cleanId = sanitizeFirestoreId(caseId);
    const path = `operatorCases/${cleanId}`;
    try {
      await firestoreSdk.deleteDoc(firestoreSdk.doc(db, 'operatorCases', cleanId));
    } catch (err) {
      handleFirestoreError(err, OperationType.DELETE, path, auth);
    }
  }
}
