import json
from presidio_analyzer import AnalyzerEngine
from presidio_anonymizer import AnonymizerEngine
from presidio_anonymizer.entities import OperatorConfig

analyzer = AnalyzerEngine()
anonymizer = AnonymizerEngine()

PII_ENTITIES = [
    "PERSON",
    "PHONE_NUMBER",
    "EMAIL_ADDRESS",
    "LOCATION",
    "US_SSN",
    "DATE_TIME",
    "MEDICAL_LICENSE",
]


def extract_clinical_summary(fhir_bytes: bytes) -> str:
    """Extracts human-readable patient demographics and clinical entries from a FHIR R4 Bundle."""
    bundle = json.loads(fhir_bytes.decode("utf-8"))
    if bundle.get("resourceType") != "Bundle":
        raise ValueError("Invalid file: expected a FHIR R4 Bundle.")

    lines = []
    for entry in bundle.get("entry", []):
        resource = entry.get("resource", {})
        rtype = resource.get("resourceType")

        if rtype == "Patient":
            name_obj = (resource.get("name") or [{}])[0]
            full_name = f"{' '.join(name_obj.get('given', []))} {name_obj.get('family', '')}".strip()
            dob = resource.get("birthDate", "Unknown")
            gender = resource.get("gender", "Unknown")
            lines.append(f"Patient: {full_name}, DOB: {dob}, Gender: {gender}")

        elif rtype == "Condition":
            cond = resource.get("code", {}).get("text")
            status = resource.get("clinicalStatus", {}).get("coding", [{}])[0].get("code")
            if cond:
                lines.append(f"Condition ({status}): {cond}")

        elif rtype == "Observation":
            obs_name = resource.get("code", {}).get("text")
            val_qty = resource.get("valueQuantity", {})
            if obs_name and val_qty:
                lines.append(f"Lab/Observation: {obs_name} = {val_qty.get('value')} {val_qty.get('unit', '')}")

        elif rtype == "MedicationRequest":
            med = resource.get("medicationCodeableConcept", {}).get("text")
            if med:
                lines.append(f"Medication: {med}")

    return "\n".join(lines)


def redact_pii(raw_text: str) -> dict:
    """Detects and replaces PII tokens with bracketed entity tags."""
    results = analyzer.analyze(
        text=raw_text,
        entities=PII_ENTITIES,
        language="en",
        score_threshold=0.6,
    )

    operators = {
        entity: OperatorConfig("replace", {"new_value": f"[{entity}]"})
        for entity in PII_ENTITIES
    }

    anonymized = anonymizer.anonymize(
        text=raw_text,
        analyzer_results=results,
        operators=operators,
    )

    return {
        "sanitized_text": anonymized.text,
        "entities_redacted": [
            {"entity_type": r.entity_type, "score": round(r.score, 2)}
            for r in results
        ],
    }