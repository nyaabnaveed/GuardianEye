package com.guardianeye.ui;

import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import javafx.concurrent.Task;

/**
 * Runs file operations off the JavaFX Application Thread so the window never freezes.
 * Task callbacks ({@code setOnSucceeded}, {@code setOnFailed}) are delivered on the FX thread.
 */
public final class Background {

    private static final ExecutorService POOL = Executors.newSingleThreadExecutor(runnable -> {
        Thread t = new Thread(runnable, "guardianeye-io");
        t.setDaemon(true); // never keeps the application alive after the window closes
        return t;
    });

    private Background() {
    }

    
    public static void run(Task<?> task) {
        POOL.execute(task);
    }
}
