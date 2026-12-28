let auth = null;
let firebase = null;
let authConfig = null;

/** Loads the sign-in settings of this server. onUser is told about every change of the signed-in user. */
export async function initAuth(onUser) {
  try {
    const res = await fetch('/api/auth/client-config');
    if (!res.ok) return;
    authConfig = await res.json();
    if (!authConfig.firebase?.apiKey || !authConfig.firebase?.projectId) return;
    const [{ initializeApp }, authModule] = await Promise.all([
      import('https://www.gstatic.com/firebasejs/11.6.1/firebase-app.js'),
      import('https://www.gstatic.com/firebasejs/11.6.1/firebase-auth.js'),
    ]);
    firebase = authModule;
    auth = firebase.getAuth(initializeApp(authConfig.firebase));
    await auth.authStateReady();
    firebase.onAuthStateChanged(auth, onUser);
  } catch (err) {
    console.error('[Auth] Google sign-in is not available:', err);
  }
}

export const isAuthRequired = () => Boolean(authConfig?.auth_required);

export const isGoogleAvailable = () => auth !== null;

/** This server offers Google sign-in, but Google has not answered. */
export const isGoogleMissing = () => !auth && Boolean(authConfig?.firebase?.apiKey);

export const getCurrentUser = () => auth?.currentUser ?? null;

export async function getFreshIdToken() {
  if (!auth?.currentUser) return null;
  return auth.currentUser.getIdToken().catch(() => {
    throw new Error('Your Google sign-in could not be renewed. Check your connection, or sign out and in again.');
  });
}

export async function signInWithGoogle() {
  try {
    const google = new firebase.GoogleAuthProvider();
    google.setCustomParameters({ prompt: 'select_account' }); // or a refused account would be taken again
    await firebase.signInWithPopup(auth, google);
  } catch (err) {
    if (/popup|cancelled/.test(err.code)) throw new Error('The sign-in window was closed or blocked by the browser.', { cause: err });
    throw err;
  }
}

export const signOutUser = () => firebase.signOut(auth);
