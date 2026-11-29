package com.guardianeye.metadata;

import java.util.List;

/** Internal result shared by the format specific cleaners. */
record CleanResult(byte[] data, List<String> removed) {
}
