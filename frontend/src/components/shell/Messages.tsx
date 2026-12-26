import { Popover } from "@base-ui/react/popover";
import { Bell } from "lucide-react";
import { useEffect, useRef, useState } from "react";

import { Link } from "../../hooks/route";
import { useSession } from "../../hooks/session";
import { useApi } from "../../hooks/useApi";
import { post } from "../../services/api";
import { moment, number, plural } from "../../services/format";
import type { Listed, Notification } from "../../services/types";
import { SeverityBadge } from "../badges";
import { Empty, Problem } from "../layout";
import { Button, buttonClass } from "../ui/button";
import { announce } from "../ui/toast";

/** Messages que l'automatisation adresse aux analystes. */
export function Messages() {
  const session = useSession();
  const [open, setOpen] = useState(false);
  const { data, error, reload } = useApi<Listed<"messages", Notification>>("/notifications", 30);
  const [failure, setFailure] = useState<string>();
  const { messages = [], total = 0 } = data ?? {};
  const last = messages[0];
  const first = messages.at(-1);

  // Les messages déjà là à l'ouverture ne sont pas des nouvelles.
  const known = useRef<number>(undefined);
  useEffect(() => {
    if (!data) return;
    const before = known.current;
    known.current = Math.max(before ?? 0, data.messages[0]?.notification_id ?? 0);
    if (before === undefined) return;
    const fresh = data.messages.filter(({ notification_id }) => notification_id > before);
    const [newest] = fresh;
    if (!newest) return;
    if (fresh.length === 1) announce(newest.message, `/incidents/${newest.incident_number}`);
    else announce(`${number(fresh.length)} nouveaux messages d'incident`, "/incidents");
  }, [data]);

  async function markRead() {
    if (!last || !first) return;
    try {
      await post("/notifications/read", {
        since: first.notification_id,
        up_to: last.notification_id,
      });
      setFailure(undefined);
      reload();
    } catch (problem) {
      setFailure((problem as Error).message);
    }
  }

  return (
    <Popover.Root open={open} onOpenChange={setOpen}>
      <Popover.Trigger
        aria-label={total > 0 ? `Messages ${number(total)}` : "Messages"}
        className={buttonClass({ kind: "quiet", size: "icon" }, "relative")}
      >
        <Bell aria-hidden />
        {total > 0 && (
          <span
            aria-hidden
            className="absolute -top-0.5 -right-0.5 min-w-4 rounded-full bg-[#c42f30] px-1 text-center text-[0.6875rem] leading-4 text-white tabular-nums"
          >
            {total > 99 ? "99+" : total}
          </span>
        )}
      </Popover.Trigger>
      <Popover.Portal>
        <Popover.Positioner align="end" sideOffset={8} className="z-30">
          <Popover.Popup
            aria-label="Messages non lus"
            className="border-line bg-surface text-ink max-h-[70vh] w-96 max-w-[calc(100vw-1rem)] overflow-auto rounded-xl border shadow-2xl outline-none transition-opacity duration-150 data-ending-style:opacity-0 data-starting-style:opacity-0"
          >
            {error ? (
              <Problem error={error} retry={reload} />
            ) : total === 0 ? (
              <Empty>Aucun message non lu.</Empty>
            ) : (
              <>
                <ul>
                  {messages.map((message) => (
                    <li key={message.notification_id} className="border-line border-b px-4 py-3">
                      <div className="text-soft mb-1 flex justify-between text-xs">
                        <SeverityBadge value={message.severity} />
                        {moment(message.created_at)}
                      </div>
                      <Link
                        href={`/incidents/${message.incident_number}`}
                        onClick={() => setOpen(false)}
                      >
                        {message.message}
                      </Link>
                    </li>
                  ))}
                </ul>
                {messages.length < total && (
                  <p className="text-soft px-4 pt-3">
                    {plural(total - messages.length, "message plus ancien", "messages plus anciens")}{" "}
                    : marquez ceux-ci comme lus pour les voir.
                  </p>
                )}
                {failure && (
                  <p role="alert" className="px-4 pt-3">
                    {failure}
                  </p>
                )}
                {session.may("analyst") && (
                  <div className="p-3 text-right">
                    <Button onClick={() => void markRead()}>Marquer ces messages comme lus</Button>
                  </div>
                )}
              </>
            )}
          </Popover.Popup>
        </Popover.Positioner>
      </Popover.Portal>
    </Popover.Root>
  );
}
