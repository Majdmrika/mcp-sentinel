import { Maximize2, ZoomIn, ZoomOut } from "lucide-react";
import { CustomChart, ScatterChart } from "echarts/charts";
import { DataZoomComponent, GridComponent, TooltipComponent } from "echarts/components";
import { init, use as register, type ECharts, type EChartsCoreOption } from "echarts/core";
import { CanvasRenderer } from "echarts/renderers";
import { useEffect, useMemo, useRef } from "react";

import { usePalette, type Palette } from "../../design/palette";
import { navigate } from "../../hooks/route";
import { moment, plural } from "../../services/format";
import { DECISIONS, SEVERITIES, SEVERITY_COLORS, SEVERITY_ORDER, word } from "../../services/labels";
import type { Alert, Call, Decision, IncidentEntry } from "../../services/types";
import { Button } from "../ui/button";
import { story, type Fact, type Story } from "./lanes";

// Seulement les morceaux employés : le reste de la bibliothèque n'est pas envoyé au navigateur.
register([CanvasRenderer, CustomChart, ScatterChart, DataZoomComponent, GridComponent, TooltipComponent]);

const LANE = 28;

/**
 * La forme distingue aussi les décisions : la couleur ne suffit pas à tout le monde. La hauteur
 * les sépare : une session enchaîne ses appels en quelques secondes, et un refus cacherait le reste.
 */
const MARKS: Record<
  Decision,
  { symbol: string; size: number; shift: number; sign: string; color: string }
> = {
  allow: { symbol: "circle", size: 7, shift: -8, sign: "●", color: "text-allow" },
  require_approval: { symbol: "diamond", size: 10, shift: 0, sign: "◆", color: "text-approval" },
  deny: { symbol: "triangle", size: 9, shift: 8, sign: "▲", color: "text-deny" },
};

/** « {mot|texte} » a un sens pour la bibliothèque : un nom venu d'ailleurs ne doit pas en avoir. */
function plain(text: string) {
  return text.replaceAll("{", "{\u200B");
}

function optionOf(told: Story, colors: Palette): EChartsCoreOption {
  const [first, last] = told.span ?? [0, 0];
  const margin = Math.max(30_000, (last - first) * 0.02);
  const point = (fact: Fact) => ({ value: [fact.from, fact.lane], fact });
  const decided = (decision: Decision | undefined) =>
    told.calls.filter((call) => call.decision === decision).map(point);
  return {
    animation: false,
    textStyle: { fontFamily: "Inter Variable, sans-serif" },
    grid: { left: 0, right: 12, top: 4, bottom: 46, containLabel: true },
    xAxis: {
      type: "time",
      min: first - margin,
      max: last + margin,
      axisLine: { lineStyle: { color: colors.strong } },
      axisTick: { show: false },
      splitLine: { show: true, lineStyle: { color: colors.line } },
      axisLabel: {
        color: colors.soft,
        // Sans hauteur donnée, elle dépend des polices du PC, et celle des lignes avec elle.
        lineHeight: 16,
        hideOverlap: true,
        formatter: {
          year: "{dd}/{MM}/{yyyy}",
          month: "{dd}/{MM}",
          day: "{dd}/{MM}",
          hour: "{HH}:{mm}",
          minute: "{HH}:{mm}",
          second: "{HH}:{mm}:{ss}",
          millisecond: "{HH}:{mm}:{ss}",
        },
      },
    },
    yAxis: {
      type: "category",
      data: told.lanes.map(plain),
      inverse: true,
      axisLine: { show: false },
      axisTick: { show: false },
      splitLine: { show: true, lineStyle: { color: colors.line } },
      axisLabel: { color: colors.ink, width: 130, overflow: "truncate" },
    },
    dataZoom: [
      // Sans la touche Ctrl, la molette fait défiler la page, comme partout ailleurs.
      { id: "inside", type: "inside", filterMode: "weakFilter", zoomOnMouseWheel: "ctrl" },
      {
        id: "slider",
        type: "slider",
        filterMode: "weakFilter",
        height: 18,
        bottom: 6,
        brushSelect: false,
        showDetail: false,
        showDataShadow: false,
        borderColor: colors.line,
        fillerColor: colors.raised,
        handleStyle: { color: colors.surface, borderColor: colors.strong },
        moveHandleStyle: { color: colors.strong },
        emphasis: { moveHandleStyle: { color: colors.accent } },
      },
    ],
    tooltip: {
      // Le mode habituel écrit des attributs « style », que la politique de sécurité refuse.
      renderMode: "richText",
      confine: true,
      backgroundColor: colors.surface,
      borderColor: colors.strong,
      textStyle: { color: colors.ink, fontSize: 12, lineHeight: 18 },
      formatter: ({ data }: { data: { fact: Fact } }) => plain(data.fact.text),
    },
    series: [
      {
        id: "alertes",
        type: "custom",
        clip: true,
        encode: { x: [0, 2], y: 1 },
        data: told.alerts.map((alert) => ({
          value: [alert.from, alert.lane, alert.to],
          fact: alert,
          itemStyle: { color: colors[alert.severity as keyof Palette] ?? colors.low },
        })),
        renderItem: (_: unknown, api: DrawingApi) => {
          const [left = 0, middle = 0] = api.coord([api.value(0), api.value(1)]);
          const [right = 0] = api.coord([api.value(2), api.value(1)]);
          // Une alerte brève garde une largeur que l'on peut viser.
          return {
            type: "rect",
            shape: { x: left, y: middle - 6, width: Math.max(6, right - left), height: 12, r: 3 },
            style: { fill: api.visual("color"), opacity: 0.75, stroke: colors.surface, lineWidth: 1 },
          };
        },
      },
      ...(["allow", "require_approval", "deny"] as const).map((decision) => ({
        id: decision,
        type: "scatter",
        symbol: MARKS[decision].symbol,
        symbolSize: MARKS[decision].size,
        symbolOffset: [0, MARKS[decision].shift],
        itemStyle: {
          color: colors[decision === "require_approval" ? "approval" : decision],
          opacity: 0.8,
          borderColor: colors.surface,
          borderWidth: 1,
        },
        data: decided(decision),
      })),
      {
        id: "sans décision",
        type: "scatter",
        symbolSize: 8,
        itemStyle: { color: colors.low },
        data: decided(undefined),
      },
      {
        id: "gestes",
        type: "scatter",
        symbol: "rect",
        symbolSize: 9,
        cursor: "default",
        itemStyle: { color: colors.ink, borderColor: colors.surface, borderWidth: 1 },
        data: told.gestures.map(point),
      },
    ],
  };
}

type DrawingApi = {
  value: (dimension: number) => number;
  coord: (value: [number, number]) => number[];
  visual: (name: "color") => string;
};

/**
 * Alertes, appels et gestes sur une même ligne de temps. Le dessin est un complément : tout ce
 * qu'il montre se lit aussi dans les tableaux de la page.
 */
export default function Chronology({
  alerts,
  calls,
  entries = [],
}: {
  alerts: readonly Alert[];
  calls: readonly Call[];
  entries?: readonly IncidentEntry[];
}) {
  const colors = usePalette();
  const told = useMemo(() => story(alerts, calls, entries), [alerts, calls, entries]);
  const place = useRef<HTMLDivElement>(null);
  const chart = useRef<ECharts>(null);

  useEffect(() => {
    if (!place.current) return undefined;
    const made = init(place.current);
    chart.current = made;
    made.on("click", ({ data }) => {
      const { href } = (data as { fact: Fact }).fact;
      if (href) navigate(href);
    });
    const observer = new ResizeObserver(() => made.resize());
    observer.observe(place.current);
    return () => {
      observer.disconnect();
      made.dispose();
    };
  }, []);

  useEffect(() => {
    // Une relecture ne fait pas perdre l'endroit que l'on regardait : le zoom n'est pas redonné.
    chart.current?.setOption(optionOf(told, colors), { replaceMerge: ["series"] });
  }, [told, colors]);

  /** Garde la part voulue de ce qui est visible, autour de son milieu. */
  function zoom(share: number) {
    const [shown] = (chart.current?.getOption().dataZoom ?? []) as { start: number; end: number }[];
    if (!shown) return;
    const half = Math.max(0.05, ((shown.end - shown.start) / 2) * share);
    const middle = (shown.start + shown.end) / 2;
    chart.current?.dispatchAction({
      type: "dataZoom",
      start: Math.max(0, middle - half),
      end: Math.min(100, middle + half),
    });
  }

  const [from, to] = told.span ?? [0, 0];
  return (
    <figure className="m-0">
      <div className="mb-2 flex flex-wrap items-center justify-between gap-2">
        <figcaption className="text-soft flex flex-wrap gap-x-4 gap-y-1 text-xs">
          {alerts.length > 0 &&
            SEVERITY_ORDER.filter((name) => alerts.some(({ severity }) => severity === name)).map(
              (name) => (
                <span key={name} className="inline-flex items-center gap-1.5">
                  <span aria-hidden className={`h-2.5 w-4 rounded-sm ${SEVERITY_COLORS[name]}`} />
                  alerte {word(SEVERITIES, name)}
                </span>
              ),
            )}
          {(Object.keys(MARKS) as Decision[])
            .filter((name) => calls.some(({ decision }) => decision === name))
            .map((name) => (
              <span key={name} className="inline-flex items-center gap-1.5">
                <span aria-hidden className={MARKS[name].color}>
                  {MARKS[name].sign}
                </span>
                {word(DECISIONS, name)}
              </span>
            ))}
          {entries.length > 0 && (
            <span className="inline-flex items-center gap-1.5">
              <span aria-hidden className="bg-ink size-2" />
              geste ou note
            </span>
          )}
        </figcaption>
        <div className="flex gap-1">
          <Button kind="quiet" size="icon" aria-label="Rapprocher" onClick={() => zoom(0.5)}>
            <ZoomIn aria-hidden />
          </Button>
          <Button kind="quiet" size="icon" aria-label="Éloigner" onClick={() => zoom(2)}>
            <ZoomOut aria-hidden />
          </Button>
          <Button kind="quiet" size="icon" aria-label="Tout voir" onClick={() => zoom(Infinity)}>
            <Maximize2 aria-hidden />
          </Button>
        </div>
      </div>
      <p className="sr-only">
        {`Du ${moment(new Date(from).toISOString())} au ${moment(new Date(to).toISOString())} : ${plural(
          alerts.length,
          "alerte",
        )}, ${plural(calls.length, "appel")}, ${plural(entries.length, "geste")}. Les tableaux qui suivent en donnent le détail.`}
      </p>
      <div
        ref={place}
        aria-hidden
        data-testid="chronologie"
        className="w-full"
        style={{ height: told.lanes.length * LANE + 74 }}
      />
    </figure>
  );
}
