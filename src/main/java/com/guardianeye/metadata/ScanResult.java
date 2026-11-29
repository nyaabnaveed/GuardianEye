package com.guardianeye.metadata;

import java.util.List;

/** Internal result shared by the format specific scanners. */
record ScanResult(int width, int height, List<MetadataEntry> entries, List<String> containers, int orientation) {
}
