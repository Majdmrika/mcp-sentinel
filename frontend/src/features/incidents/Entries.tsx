import { moment } from "../../services/format";
import { ENTRY_ACTIONS, word } from "../../services/labels";
import type { IncidentFile } from "../../services/types";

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
