import { Link } from "react-router-dom";
import type { PredictionResult } from "./api";
import { Badge, DataTable, date, score, titleCase } from "./components";

export function PredictionTable({
  name,
  results,
  showRowNumber = false,
}: {
  name: string;
  results: (PredictionResult & { row_number?: number })[];
  showRowNumber?: boolean;
}) {
  return (
    <>
      <p className="panel-body muted">
        An attack prediction flags traffic for review. Independent evidence is
        required to confirm malicious activity.
      </p>
      <DataTable
        name={name}
        headers={[
          ...(showRowNumber ? ["Source row"] : []),
          "Prediction",
          "Classification",
          "Attack score",
          "Threshold",
          "Model",
          "Source",
          "Submitted",
          "Alert",
        ]}
        rows={results.map((row) => ({
          key: row.prediction_id,
          cells: [
            ...(showRowNumber ? [row.row_number] : []),
            <Link to={`/predictions/${row.prediction_id}`}>
              #{row.prediction_id}
            </Link>,
            <Badge value={row.label} />,
            score(row.attack_score),
            score(row.threshold),
            row.model,
            row.input_source ? titleCase(row.input_source) : "—",
            row.created_at ? date(row.created_at) : "—",
            row.alert_id ? (
              <Link to={`/alerts/${row.alert_id}`}>#{row.alert_id}</Link>
            ) : (
              "—"
            ),
          ],
        }))}
      />
    </>
  );
}
