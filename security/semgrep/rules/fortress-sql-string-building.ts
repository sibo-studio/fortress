declare const pool: { query(sql: string, params?: unknown[]): Promise<unknown> };
declare const prisma: {
  $queryRawUnsafe(sql: string): Promise<unknown>;
  $queryRaw(strings: TemplateStringsArray, ...values: unknown[]): Promise<unknown>;
};
declare const id: string;

// ruleid: fortress-sql-string-building
pool.query(`SELECT * FROM users WHERE id = ${id}`);

// ruleid: fortress-sql-string-building
pool.query("SELECT * FROM users WHERE id = " + id);

// ruleid: fortress-sql-string-building
prisma.$queryRawUnsafe("SELECT 1");

// ok: fortress-sql-string-building
pool.query("SELECT * FROM users WHERE id = $1", [id]);

// ok: fortress-sql-string-building
prisma.$queryRaw`SELECT * FROM users WHERE id = ${id}`;
