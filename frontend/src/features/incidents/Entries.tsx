import { useState } from "react";

import { Button } from "../../components/ui/button";
import { moment, number } from "../../services/format";
import { ENTRY_ACTIONS, word } from "../../services/labels";
import type { IncidentFile } from "../../services/types";

const SHOWN_FIRST = 12;

/** Journal d'un dossier ouvert à l'écran : le dernier geste d'abord. Un rapport le montre en entier. */
export function LastEntries({ entries }: { entries: IncidentFile["entries"] }) {
  const [whole, setWhole] = useState(false);
  const latest = entries.toReversed();
  return (
    <>
      <Entries entries={whole ? latest : latest.slice(0, SHOWN_FIRST)} />
      {!whole && latest.length > SHOWN_FIRST && (
        <p className="mt-4 text-center">
          <Button kind="quiet" onClick={() => setWhole(true)}>
            Montrer les {number(latest.length)} gestes
          </Button>
        </p>
      )}
    </>
  );
}

export function Entries({ entries }: { entries: IncidentFile["entries"] }) {
  return (
    <ol className="border-line ml-1 flex flex-col gap-4 border-l pl-5">
      {entries.map((entry) => (
        <li key={entry.revision} className="relative print:break-inside-avoid">
          <span
            aria-hidden
            className="bg-strong border-surface absolute top-1 -left-[1.6rem] size-2.5 rounded-full border-2"
          />
          <p className="text-soft text-xs">
            {moment(entry.recorded_at)}, {entry.author}
          </p>
          <p className="font-medium">{word(ENTRY_ACTIONS, entry.action)}</p>
          <p className="break-words whitespace-pre-line">{entry.text}</p>
        </li>
      ))}
    </ol>
  );
}
