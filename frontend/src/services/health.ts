const DATABASE_STATES = ["ok", "unreachable"] as const;
const MIGRATION_STATES = ["ok", "outdated", "unknown"] as const;

export interface Readiness {
  database: (typeof DATABASE_STATES)[number];
  migrations: (typeof MIGRATION_STATES)[number];
}

function isReadiness(value: unknown): value is Readiness {
  if (typeof value !== "object" || value === null) {
    return false;
  }
  const { database, migrations } = value as Record<string, unknown>;
  return (
    DATABASE_STATES.some((state) => state === database) &&
    MIGRATION_STATES.some((state) => state === migrations)
  );
}

/** Lit l'état réel du backend. Un 503 est une réponse valide : « je tourne, mais pas prêt ». */
export async function fetchReadiness(signal: AbortSignal): Promise<Readiness> {
  const response = await fetch("/api/health/ready", { signal });
  if (response.status !== 200 && response.status !== 503) {
    throw new Error(`Réponse inattendue du backend : HTTP ${response.status}`);
  }
  const body: unknown = await response.json();
  if (!isReadiness(body)) {
    throw new Error("Réponse du backend dans un format inconnu");
  }
  return body;
}
