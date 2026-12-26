import {
  BookOpen,
  Database,
  FileText,
  FolderOpen,
  KeyRound,
  LayoutDashboard,
  ListTree,
  Siren,
  Waypoints,
  type LucideIcon,
} from "lucide-react";

type Entry = { href: string; name: string; icon: LucideIcon };

/** Pages de la console, rangées selon ce qu'un analyste vient faire. */
export const MENU: readonly { group: string; pages: readonly Entry[] }[] = [
  {
    group: "Surveiller",
    pages: [
      { href: "/", name: "Vue d'ensemble", icon: LayoutDashboard },
      { href: "/alertes", name: "Alertes de sécurité", icon: Siren },
      { href: "/incidents", name: "Incidents", icon: FolderOpen },
    ],
  },
  {
    group: "Enquêter",
    pages: [
      { href: "/evenements", name: "Événements", icon: ListTree },
      { href: "/menaces", name: "Renseignement", icon: BookOpen },
    ],
  },
  {
    group: "Contrôler",
    pages: [
      { href: "/surveillance", name: "Agents et serveurs MCP", icon: Waypoints },
      { href: "/regles", name: "Règles d'accès", icon: KeyRound },
    ],
  },
  {
    group: "Exploiter",
    pages: [
      { href: "/splunk", name: "Intégration Splunk", icon: Database },
      { href: "/rapports", name: "Rapports", icon: FileText },
    ],
  },
];
