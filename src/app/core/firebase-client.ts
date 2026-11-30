import type { FirebaseApp } from 'firebase/app';
import type { Auth, GoogleAuthProvider } from 'firebase/auth';
import type { Firestore } from 'firebase/firestore';
import firebaseConfig from '../../../firebase-applet-config.json';

export enum OperationType {
  CREATE = 'create',
  UPDATE = 'update',
  DELETE = 'delete',
  LIST = 'list',
  GET = 'get',
  WRITE = 'write',
}

export interface FirestoreErrorInfo {
  error: string;
  operationType: OperationType;
  path: string | null;
  authInfo: {
    userId?: string | null;
    email?: string | null;
    emailVerified?: boolean | null;
    isAnonymous?: boolean | null;
    tenantId?: string | null;
    providerInfo?: {
      providerId?: string | null;
      email?: string | null;
    }[];
  };
}

export interface FirebaseRuntimeHandles {
  app: FirebaseApp;
  auth: Auth;
  db: Firestore;
  googleProvider: GoogleAuthProvider;
  authSdk: typeof import('firebase/auth');
  firestoreSdk: typeof import('firebase/firestore');
}

let cachedHandlesPromise: Promise<FirebaseRuntimeHandles> | null = null;
let connectionTested = false;

export function getFirebaseRuntimeHandles(): Promise<FirebaseRuntimeHandles> {
  if (cachedHandlesPromise) {
    return cachedHandlesPromise;
  }

  cachedHandlesPromise = (async () => {
    const [appSdk, authSdk, firestoreSdk] = await Promise.all([
      import('firebase/app'),
      import('firebase/auth'),
      import('firebase/firestore'),
    ]);

    const existingApps = appSdk.getApps();
    const app = existingApps.length > 0 ? existingApps[0] : appSdk.initializeApp(firebaseConfig);
    const db = firestoreSdk.getFirestore(app, firebaseConfig.firestoreDatabaseId);
    const auth = authSdk.getAuth(app);
    const googleProvider = new authSdk.GoogleAuthProvider();
    googleProvider.setCustomParameters({ prompt: 'select_account' });

    const handles: FirebaseRuntimeHandles = {
      app,
      auth,
      db,
      googleProvider,
      authSdk,
      firestoreSdk,
    };

    if (!connectionTested) {
      connectionTested = true;
      void validateFirestoreConnection(handles);
    }

    return handles;
  })();

  return cachedHandlesPromise;
}

export async function validateFirestoreConnection(
  handles: FirebaseRuntimeHandles
): Promise<'online' | 'offline'> {
  const { db, firestoreSdk } = handles;
  try {
    await firestoreSdk.getDocFromServer(firestoreSdk.doc(db, 'test', 'connection'));
    return 'online';
  } catch (error) {
    if (error instanceof Error && error.message.includes('the client is offline')) {
      console.error('Please check your Firebase configuration (Firestore client is offline).');
      return 'offline';
    }
    return 'online';
  }
}

export function handleFirestoreError(
  error: unknown,
  operationType: OperationType,
  path: string | null,
  auth: Auth
): never {
  const currentUser = auth.currentUser;
  const errInfo: FirestoreErrorInfo = {
    error: error instanceof Error ? error.message : String(error),
    authInfo: {
      userId: currentUser?.uid ?? null,
      email: currentUser?.email ?? null,
      emailVerified: currentUser?.emailVerified ?? null,
      isAnonymous: currentUser?.isAnonymous ?? null,
      tenantId: currentUser?.tenantId ?? null,
      providerInfo:
        currentUser?.providerData?.map((provider) => ({
          providerId: provider.providerId,
          email: provider.email,
        })) ?? [],
    },
    operationType,
    path,
  };
  console.error('Firestore Error: ', JSON.stringify(errInfo));
  throw new Error(JSON.stringify(errInfo));
}
