"""Enrich observed VID/PID pairs with names from a local usb.ids snapshot."""

from pathlib import Path
import re

SYSTEM_DATABASES = (
    Path("/usr/share/hwdata/usb.ids"),
    Path("/usr/share/misc/usb.ids"),
    Path("/var/lib/usbutils/usb.ids"),
    Path("/usr/share/usb.ids"),
)
VENDOR = re.compile(r"^([0-9a-fA-F]{4})[ \t]+(.+)$")
PRODUCT = re.compile(r"^\t([0-9a-fA-F]{4})[ \t]+(.+)$")


def add_usb_id_names(result: dict, path: Path | None = None) -> None:
    """Attach catalog evidence to descriptor observations without changing captured fields."""
    database = path if path is not None else next((file for file in SYSTEM_DATABASES if file.is_file()), None)
    if database is None:
        return
    observations = [item for row in result["devices"] for item in row["device_descriptor_observations"]
                    if "vid" in item]
    wanted = {item["vid"] for item in observations}
    products = {(item["vid"], item["pid"]) for item in observations if "pid" in item}
    vendor_names = {}
    product_names = {}
    vendor = None
    with database.open(encoding="utf-8", errors="replace") as source:
        for line in source:
            if not line.strip() or line.startswith("#"):
                continue
            if line.startswith("\t"):
                match = PRODUCT.match(line)
                if vendor in wanted and match:
                    key = (vendor, int(match[1], 16))
                    if key in products:
                        product_names[key] = clean_name(match[2])
                continue
            match = VENDOR.match(line)
            vendor = int(match[1], 16) if match else None
            if vendor in wanted:
                vendor_names[vendor] = clean_name(match[2])
    for item in observations:
        vid = item["vid"]
        vendor_name = vendor_names.get(vid)
        product_name = product_names.get((vid, item.get("pid")))
        if vendor_name or product_name:
            item["usb_ids"] = {"source": str(database), "vendor": vendor_name, "product": product_name}


def clean_name(value: str) -> str:
    return "".join(char if char.isprintable() else " " for char in value).strip()
