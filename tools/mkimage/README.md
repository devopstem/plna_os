# mkimage

Host stub for PLNA factory / OTA packaging ([ADR-003](../../docs/ADR-003-verified-boot-ab-images.md)).

Does **not** invoke `fastboot` or write to devices. Emits layouts, digests, and placeholder images for CI and documentation.

```bash
./tools/mkimage/mkimage factory --board boards/generic-phone --out dist
./tools/mkimage/mkimage ota --board boards/generic-phone --out dist
./tools/mkimage/mkimage print-flash --flash dist/plna-factory-generic-phone-0.6.0/flash.json
```

Schemas: [`schemas/flash.schema.json`](../../schemas/flash.schema.json), [`schemas/plnaimg.schema.json`](../../schemas/plnaimg.schema.json).
