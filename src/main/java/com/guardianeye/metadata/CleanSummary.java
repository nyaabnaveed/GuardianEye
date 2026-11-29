package com.guardianeye.metadata;

import java.nio.file.Path;
import java.util.List;

/**
 * Outcome of a successful clean operation.
 *
 * @param output          the file that was written
 * @param originalSize    size of the source image in bytes
 * @param cleanedSize     size of the cleaned image in bytes
 * @param removed         what was removed (one line per block)
 * @param orientationKept true when only the orientation tag was deliberately preserved
 */
public record CleanSummary(Path output, long originalSize, long cleanedSize, List<String> removed,
                           boolean orientationKept) {
}
