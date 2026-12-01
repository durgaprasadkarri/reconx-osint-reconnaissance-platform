import { integer, jsonb, pgTable, serial, text, timestamp } from "drizzle-orm/pg-core";

export const scans = pgTable("scans", {
  id: serial("id").primaryKey(),
  target: text("target").notNull(),
  username: text("username").notNull().default("anonymous"),
  scanType: text("scan_type").notNull(),
  status: text("status").notNull().default("completed"),
  result: jsonb("result").notNull().default({}),
  summary: jsonb("summary").notNull().default({}),
  findingsCount: integer("findings_count").notNull().default(0),
  subdomainsCount: integer("subdomains_count").notNull().default(0),
  ipsCount: integer("ips_count").notNull().default(0),
  emailsCount: integer("emails_count").notNull().default(0),
  phonesCount: integer("phones_count").notNull().default(0),
  domainsCount: integer("domains_count").notNull().default(0),
  durationMs: integer("duration_ms").notNull().default(0),
  error: text("error"),
  createdAt: timestamp("created_at", { withTimezone: true }).notNull().defaultNow(),
});

export const targets = pgTable("targets", {
  id: serial("id").primaryKey(),
  name: text("name").notNull(),
  kind: text("kind").notNull().default("domain"),
  note: text("note"),
  username: text("username").notNull().default("anonymous"),
  lastScanAt: timestamp("last_scan_at", { withTimezone: true }),
  lastScanStatus: text("last_scan_status"),
  createdAt: timestamp("created_at", { withTimezone: true }).notNull().defaultNow(),
});

export const audit = pgTable("audit_log", {
  id: serial("id").primaryKey(),
  username: text("username").notNull().default("anonymous"),
  action: text("action").notNull(),
  detail: text("detail"),
  createdAt: timestamp("created_at", { withTimezone: true }).notNull().defaultNow(),
});

export type ScanRow = typeof scans.$inferSelect;
export type NewScanRow = typeof scans.$inferInsert;
export type TargetRow = typeof targets.$inferSelect;
export type AuditRow = typeof audit.$inferSelect;
