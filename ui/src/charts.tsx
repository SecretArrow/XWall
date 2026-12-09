import { useEffect, useRef } from "react";
import * as echarts from "echarts";

interface LineChartProps {
  series: { name: string; data: [number, number][]; color: string; area?: boolean }[];
  title?: string;
  height?: number;
  unit?: string;
  max?: number;
}

/// One ECharts line chart that appends new points without re-init.
export function LiveLineChart({ series, title, height = 200, unit = "", max }: LineChartProps) {
  const ref = useRef<HTMLDivElement>(null);
  const chartRef = useRef<echarts.ECharts | null>(null);
  const seriesRef = useRef(series);

  useEffect(() => {
    if (!ref.current) return;
    chartRef.current = echarts.init(ref.current, undefined, { renderer: "canvas" });
    const ro = new ResizeObserver(() => chartRef.current?.resize());
    ro.observe(ref.current);
    return () => {
      ro.disconnect();
      chartRef.current?.dispose();
      chartRef.current = null;
    };
  }, []);

  useEffect(() => {
    seriesRef.current = series;
    const chart = chartRef.current;
    if (!chart) return;
    chart.setOption({
      grid: { top: 28, right: 14, bottom: 22, left: 48 },
      tooltip: {
        trigger: "axis",
        backgroundColor: "rgba(15,23,42,.92)",
        borderColor: "#1e293b",
        textStyle: { color: "#e2e8f0", fontSize: 11 },
        valueFormatter: (v: number) => (v != null ? `${v.toFixed(1)}${unit}` : "-"),
      },
      legend: {
        show: series.length > 1,
        top: 0,
        right: 0,
        textStyle: { color: "#94a3b8", fontSize: 10 },
        itemWidth: 12,
        itemHeight: 8,
      },
      xAxis: {
        type: "time",
        axisLine: { lineStyle: { color: "#1e293b" } },
        axisLabel: { color: "#64748b", fontSize: 10, hideOverlap: true },
        splitLine: { show: false },
      },
      yAxis: {
        type: "value",
        max,
        name: unit,
        nameTextStyle: { color: "#64748b", fontSize: 10 },
        axisLabel: { color: "#64748b", fontSize: 10 },
        splitLine: { lineStyle: { color: "#16213a" } },
      },
      series: series.map((s) => ({
        name: s.name,
        type: "line",
        showSymbol: false,
        smooth: true,
        lineStyle: { width: 1.6, color: s.color },
        itemStyle: { color: s.color },
        areaStyle: s.area
          ? { color: new echarts.graphic.LinearGradient(0, 0, 0, 1, [
              { offset: 0, color: s.color + "55" },
              { offset: 1, color: s.color + "00" },
            ]) }
          : undefined,
        data: s.data,
      })),
    });
  }, [series, unit, max]);

  return (
    <div className="chart-card">
      {title && <div className="chart-title">{title}</div>}
      <div ref={ref} style={{ width: "100%", height }} />
    </div>
  );
}

interface BarChartProps {
  data: { name: string; value: number }[];
  title?: string;
  height?: number;
  color?: string;
  formatter?: (v: number) => string;
}

export function TopBarChart({ data, title, height = 220, color = "#22d3ee", formatter }: BarChartProps) {
  const ref = useRef<HTMLDivElement>(null);
  const chartRef = useRef<echarts.ECharts | null>(null);

  useEffect(() => {
    if (!ref.current) return;
    chartRef.current = echarts.init(ref.current, undefined, { renderer: "canvas" });
    const ro = new ResizeObserver(() => chartRef.current?.resize());
    ro.observe(ref.current);
    return () => {
      ro.disconnect();
      chartRef.current?.dispose();
      chartRef.current = null;
    };
  }, []);

  useEffect(() => {
    const chart = chartRef.current;
    if (!chart) return;
    chart.setOption({
      grid: { top: 28, right: 16, bottom: 22, left: 120 },
      tooltip: {
        trigger: "axis",
        axisPointer: { type: "shadow" },
        backgroundColor: "rgba(15,23,42,.92)",
        borderColor: "#1e293b",
        textStyle: { color: "#e2e8f0", fontSize: 11 },
        valueFormatter: (v: number) => (formatter ? formatter(v) : String(v)),
      },
      xAxis: {
        type: "value",
        axisLabel: { color: "#64748b", fontSize: 10, formatter: (v: number) => (formatter ? formatter(v) : String(v)) },
        splitLine: { lineStyle: { color: "#16213a" } },
      },
      yAxis: {
        type: "category",
        inverse: true,
        data: data.map((d) => d.name),
        axisLabel: { color: "#cbd5e1", fontSize: 11 },
        axisLine: { lineStyle: { color: "#1e293b" } },
        splitLine: { show: false },
      },
      series: [
        {
          type: "bar",
          data: data.map((d) => d.value),
          itemStyle: {
            color: new echarts.graphic.LinearGradient(0, 0, 1, 0, [
              { offset: 0, color: color + "66" },
              { offset: 1, color },
            ]),
            borderRadius: [0, 3, 3, 0],
          },
          barMaxWidth: 14,
        },
      ],
    });
  }, [data, color, formatter]);

  return (
    <div className="chart-card">
      {title && <div className="chart-title">{title}</div>}
      <div ref={ref} style={{ width: "100%", height }} />
    </div>
  );
}
