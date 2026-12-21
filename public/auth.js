/**
 * IshAstra Firebase Google Authentication Module
 * Uses short-lived ID tokens on demand; never persists raw tokens in browser storage.
 */

let firebaseAuth = null;
let googleProvider = null;
let signInWithPopupFn = null;
let signOutFn = null;
let initialized = false;
let authConfig = null;
const listeners = new Set();

function notify(user) {
  for (const cb of listeners) {
    try {
      cb(user);
    } catch {
      // ignore listener errors
    }
  }
}

export async function initAuth() {
  if (initialized) return authConfig;
  initialized = true;
  try {
    const res = await fetch('/api/auth/client-config');
    if (!res.ok) return null;
    authConfig = await res.json();
    if (!authConfig?.firebase?.apiKey || !authConfig?.firebase?.projectId) {
      return authConfig;
    }
    const [{ initializeApp, getApps, getApp }, authMod] = await Promise.all([
      import('https://www.gstatic.com/firebasejs/11.6.1/firebase-app.js'),
      import('https://www.gstatic.com/firebasejs/11.6.1/firebase-auth.js'),
    ]);
    const app = getApps().length ? getApp() : initializeApp(authConfig.firebase);
    firebaseAuth = authMod.getAuth(app);
    googleProvider = new authMod.GoogleAuthProvider();
    signInWithPopupFn = authMod.signInWithPopup;
    signOutFn = authMod.signOut;
    authMod.onAuthStateChanged(firebaseAuth, (user) => {
      notify(user || null);
    });
    return authConfig;
  } catch (err) {
    console.error('[Auth] Failed to initialize Firebase Auth:', err);
    return authConfig;
  }
}

export function onAuthChange(callback) {
  listeners.add(callback);
  return () => listeners.delete(callback);
}

export function getCurrentUser() {
  return firebaseAuth?.currentUser || null;
}

export async function getFreshIdToken() {
  if (!firebaseAuth) return null;
  if (typeof firebaseAuth.authStateReady === 'function') {
    await firebaseAuth.authStateReady();
  }
  const user = firebaseAuth.currentUser;
  if (!user) return null;
  try {
    return await user.getIdToken();
  } catch {
    return null;
  }
}

export async function signInWithGoogle() {
  if (!firebaseAuth || !signInWithPopupFn || !googleProvider) {
    await initAuth();
  }
  if (!firebaseAuth || !signInWithPopupFn || !googleProvider) {
    throw new Error('Google Sign-In is unavailable. Check browser network settings.');
  }
  const cred = await signInWithPopupFn(firebaseAuth, googleProvider);
  return cred.user;
}

export async function signOutUser() {
  if (firebaseAuth && signOutFn) {
    await signOutFn(firebaseAuth);
  }
}

export function isAuthRequired() {
  return Boolean(authConfig?.auth_required);
}
