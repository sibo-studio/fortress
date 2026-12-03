declare const jwt: string;

// ruleid: fortress-token-in-web-storage
localStorage.setItem("access_token", jwt);

// ruleid: fortress-token-in-web-storage
window.sessionStorage.setItem("session", jwt);

// ok: fortress-token-in-web-storage
localStorage.setItem("theme", "dark");
