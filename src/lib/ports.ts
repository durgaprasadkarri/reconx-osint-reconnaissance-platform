import net from "node:net";
import { randomUUID } from "node:crypto";
import { validatePortScanTarget } from "./validate";

export const COMMON_PORTS: Record<number, string> = {
  20: "FTP-Data",
  21: "FTP",
  22: "SSH",
  23: "Telnet",
  25: "SMTP",
  53: "DNS",
  67: "DHCP",
  68: "DHCP",
  69: "TFTP",
  80: "HTTP",
  110: "POP3",
  111: "RPCbind",
  123: "NTP",
  135: "MS-RPC",
  137: "NetBIOS",
  138: "NetBIOS",
  139: "NetBIOS-SSN",
  143: "IMAP",
  161: "SNMP",
  162: "SNMP-Trap",
  389: "LDAP",
  443: "HTTPS",
  445: "SMB",
  465: "SMTPS",
  514: "Syslog",
  587: "SMTP-Submission",
  631: "IPP",
  636: "LDAPS",
  993: "IMAPS",
  995: "POP3S",
  1080: "SOCKS",
  1433: "MSSQL",
  1521: "Oracle-DB",
  1723: "PPTP",
  1883: "MQTT",
  2049: "NFS",
  2181: "Zookeeper",
  2375: "Docker",
  2376: "Docker-TLS",
  3000: "Dev/Node",
  3306: "MySQL",
  3389: "RDP",
  3690: "SVN",
  4000: "Dev",
  4359: "QEMU",
  4369: "Erlang-EPMD",
  5000: "Dev/Flask",
  5060: "SIP",
  5432: "PostgreSQL",
  5672: "AMQP",
  5900: "VNC",
  5984: "CouchDB",
  5985: "WinRM-HTTP",
  5986: "WinRM-HTTPS",
  6379: "Redis",
  6443: "Kubernetes",
  7001: "Cassandra",
  8000: "HTTP-Alt",
  8008: "HTTP-Alt",
  8080: "HTTP-Proxy",
  8081: "HTTP-Alt",
  8443: "HTTPS-Alt",
  8888: "HTTP-Alt",
  9000: "Dev/Sonar",
  9090: "Prometheus",
  9200: "Elasticsearch",
  9300: "Elasticsearch",
  11211: "Memcached",
  27017: "MongoDB",
  27018: "MongoDB",
};

export const PORT_PROFILES: Record<string, number[]> = {
  quick: [21, 22, 23, 25, 53, 80, 110, 143, 443, 445, 3306, 3389, 5432, 6379, 8080, 8443, 27017],
  common: [20, 21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 443, 445, 993, 995, 1433, 1521, 2049, 3000, 3306, 3389, 5000, 5432, 5900, 6379, 8000, 8080, 8443, 8888, 9000, 9200, 27017],
  web: [80, 443, 3000, 4000, 5000, 7000, 8000, 8008, 8080, 8081, 8443, 8888, 9000, 9090],
  database: [1433, 1521, 3306, 5432, 5984, 6379, 9200, 9300, 11211, 27017, 27018],
};

export interface PortResult {
  port: number;
  protocol: "tcp";
  status: "open" | "closed" | "filtered";
  service: string | null;
  banner: string | null;
  latencyMs: number;
}

export type PortJobStatus = "queued" | "running" | "completed" | "cancelled" | "failed";

export interface PortJob {
  id: string;
  target: string;
  resolvedIp: string | null;
  ports: number[];
  status: PortJobStatus;
  total: number;
  completed: number;
  openCount: number;
  results: PortResult[];
  error: string | null;
  startedAt: string;
  finishedAt: string | null;
  timeoutMs: number;
}

const jobs = new Map<string, PortJob>();
const cancelFlags = new Map<string, boolean>();

function scanOneTcp(host: string, port: number, timeoutMs: number): Promise<PortResult> {
  return new Promise((resolve) => {
    const started = Date.now();
    const socket = new net.Socket();
    let banner = "";
    let done = false;

    const finish = (status: PortResult["status"]) => {
      if (done) return;
      done = true;
      const latencyMs = Date.now() - started;
      try {
        socket.destroy();
      } catch {
        /* ignore */
      }
      resolve({
        port,
        protocol: "tcp",
        status,
        service: COMMON_PORTS[port] ?? null,
        banner: banner.trim().slice(0, 200) || null,
        latencyMs,
      });
    };

    socket.setTimeout(timeoutMs);
    socket.once("timeout", () => finish("filtered"));
    socket.once("error", (err) => {
      const code = (err as NodeJS.ErrnoException).code;
      if (code === "ECONNREFUSED") finish("closed");
      else if (code === "ETIMEDOUT" || code === "EHOSTUNREACH" || code === "ENETUNREACH") finish("filtered");
      else finish("closed");
    });
    socket.on("data", (chunk) => {
      banner += chunk.toString("utf8", 0, 512);
      // give a tiny window for more banner data, then close as open
      setTimeout(() => finish("open"), 400);
    });
    socket.connect(port, host, () => {
      // Connected — try banner grab with minimal probe
      try {
        socket.write("HEAD / HTTP/1.0\r\n\r\n");
      } catch {
        /* ignore */
      }
      // If no banner within 900ms, report open without banner
      setTimeout(() => finish("open"), 900);
    });
  });
}

async function runJob(jobId: string, host: string, ports: number[], timeoutMs: number, concurrency: number) {
  const job = jobs.get(jobId);
  if (!job) return;
  job.status = "running";
  const queue = [...ports];
  const workers: Promise<void>[] = [];

  const worker = async () => {
    while (queue.length > 0) {
      if (cancelFlags.get(jobId)) break;
      const port = queue.shift();
      if (port === undefined) break;
      try {
        const r = await scanOneTcp(host, port, timeoutMs);
        job.results.push(r);
        if (r.status === "open") job.openCount += 1;
      } catch {
        job.results.push({ port, protocol: "tcp", status: "closed", service: COMMON_PORTS[port] ?? null, banner: null, latencyMs: 0 });
      } finally {
        job.completed += 1;
      }
    }
  };

  const n = Math.min(Math.max(1, concurrency), 20);
  for (let i = 0; i < n; i++) workers.push(worker());
  await Promise.all(workers);

  job.results.sort((a, b) => a.port - b.port);
  job.finishedAt = new Date().toISOString();
  if (cancelFlags.get(jobId)) {
    job.status = "cancelled";
  } else {
    job.status = "completed";
  }
  // prune old jobs
  if (jobs.size > 100) {
    const oldest = [...jobs.values()].sort((a, b) => +new Date(a.startedAt) - +new Date(b.startedAt))[0];
    if (oldest) {
      jobs.delete(oldest.id);
      cancelFlags.delete(oldest.id);
    }
  }
}

export async function startPortScanJob(
  target: string,
  ports: number[],
  opts: { timeoutMs?: number; concurrency?: number } = {}
): Promise<{ job: PortJob; validation: { reason: string; ips: string[] } }> {
  const timeoutMs = Math.min(Math.max(opts.timeoutMs ?? 1500, 300), 5000);
  const concurrency = Math.min(Math.max(opts.concurrency ?? 10, 1), 20);
  const validation = await validatePortScanTarget(target);
  if (!validation.allowed) {
    throw new Error(validation.reason);
  }
  const host = validation.resolvedIp ?? target.trim();
  const job: PortJob = {
    id: randomUUID(),
    target: target.trim(),
    resolvedIp: validation.resolvedIp ?? null,
    ports: [...ports],
    status: "queued",
    total: ports.length,
    completed: 0,
    openCount: 0,
    results: [],
    error: null,
    startedAt: new Date().toISOString(),
    finishedAt: null,
    timeoutMs,
  };
  jobs.set(job.id, job);
  cancelFlags.set(job.id, false);
  // fire and forget
  setImmediate(() => {
    runJob(job.id, host, ports, timeoutMs, concurrency).catch((e) => {
      const j = jobs.get(job.id);
      if (j) {
        j.status = "failed";
        j.error = (e as Error).message;
        j.finishedAt = new Date().toISOString();
      }
    });
  });
  return { job, validation: { reason: validation.reason, ips: validation.ips } };
}

export function getPortJob(id: string): PortJob | null {
  return jobs.get(id) ?? null;
}

export function stopPortJob(id: string): PortJob | null {
  const job = jobs.get(id);
  if (!job) return null;
  if (job.status === "running" || job.status === "queued") {
    cancelFlags.set(id, true);
    // status will flip to cancelled when workers notice; fast-path:
    if (job.status === "queued") {
      job.status = "cancelled";
      job.finishedAt = new Date().toISOString();
    }
  }
  return job;
}
