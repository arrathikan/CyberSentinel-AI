"""Parse bounded, prepared network-flow CSV records."""

import csv
import io
import re
from dataclasses import dataclass
from math import isfinite

from pydantic import ValidationError

from backend.app.api.correlation import FlowMetadata
from backend.app.ml.inference import MAX_FEATURE_VALUE

NUMERIC = re.compile(r"[+-]?(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)(?:[eE][+-]?[0-9]+)?")
LABEL = "binary_label"


@dataclass
class CsvFlow:
    features: dict[str, float | None]
    metadata: FlowMetadata | None


def parse_csv(raw: bytes, features: list[str], max_rows: int) -> list[CsvFlow]:
    try:
        source = raw.decode("utf-8-sig")
    except UnicodeError as exc:
        raise ValueError("CSV must be UTF-8 encoded.") from exc
    if "\0" in source:
        raise ValueError("CSV contains an invalid null byte.")
    reader = csv.reader(io.StringIO(source, newline=""), strict=True)
    optional = set(FlowMetadata.model_fields) | {LABEL}
    rows = []
    try:
        header = next(reader, [])
        if not header:
            raise ValueError("CSV requires a header and at least one data row.")
        if len(set(header)) != len(header):
            raise ValueError("CSV header contains duplicate columns.")
        missing = set(features) - set(header)
        if missing:
            raise ValueError(
                f"CSV is missing required model feature: {sorted(missing)[0]}."
            )
        if set(header) - set(features) - optional:
            raise ValueError("CSV header contains unsupported columns.")
        if [name for name in header if name in features] != features:
            raise ValueError(
                "CSV feature columns must follow the deployed model order."
            )
        for index, values in enumerate(reader, start=1):
            if index > max_rows:
                raise OverflowError(f"CSV exceeds the {max_rows}-row limit.")
            if len(values) != len(header):
                raise ValueError(f"Data row {index} has the wrong number of columns.")
            row = dict(zip(header, values, strict=True))
            converted = {}
            for name in features:
                value = row[name].strip()
                if not value or value.lower() == "null":
                    converted[name] = None
                    continue
                if len(value) > 128 or not NUMERIC.fullmatch(value):
                    raise ValueError(
                        f"Data row {index}, {name}: expected a finite number or blank."
                    )
                number = float(value)
                if not isfinite(number) or abs(number) > MAX_FEATURE_VALUE:
                    raise ValueError(
                        f"Data row {index}, {name}: expected a finite number or blank."
                    )
                converted[name] = number
            if row.get(LABEL, "").strip() not in {"", "0", "1"}:
                raise ValueError(
                    f"Data row {index}: binary_label must be 0, 1 or blank."
                )
            fields = {
                name: row[name].strip()
                for name in FlowMetadata.model_fields
                if name in row and name not in features and row[name].strip()
            }
            for port in ("source_port", "destination_port"):
                if port in fields:
                    value = fields[port]
                    if not re.fullmatch(r"[0-9]{1,5}", value):
                        raise ValueError(f"Data row {index}: invalid port metadata.")
                    fields[port] = int(value)
            try:
                metadata = FlowMetadata.model_validate(fields) if fields else None
            except ValidationError as exc:
                raise ValueError(f"Data row {index}: invalid flow metadata.") from exc
            rows.append(CsvFlow(converted, metadata))
    except csv.Error as exc:
        raise ValueError(f"Malformed CSV near line {reader.line_num}.") from exc
    if not rows:
        raise ValueError("CSV requires at least one data row.")
    return rows
