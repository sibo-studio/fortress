declare const session: { user: string };
declare const req: { headers: Record<string, string> };
declare const count: number;

// ruleid: fortress-log-sensitive
console.log("sesión:", session);

// ruleid: fortress-log-sensitive
console.error(req.headers);

// ok: fortress-log-sensitive
console.log("solicitudes procesadas:", count);
