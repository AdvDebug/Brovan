package dev.brovan.app;

import android.app.job.JobParameters;
import android.app.job.JobService;

import java.util.concurrent.atomic.AtomicBoolean;

public final class StoreDownloadJob extends JobService {

    // Binder recreates JobParameters for each call.
    private AtomicBoolean current;
    private StoreDownloadRunner runner;

    @Override
    public boolean onStartJob(JobParameters params) {
        setNotification(params, StoreDownloads.NOTIFICATION_PROGRESS, StoreDownloads.progressBuilder(this).build(),
                JobService.JOB_END_NOTIFICATION_POLICY_REMOVE);
        AtomicBoolean stop = new AtomicBoolean();
        StoreDownloadRunner started = new StoreDownloadRunner(this, new StoreDownloadRunner.Host() {
            @Override
            public boolean stopping() {
                return stop.get();
            }

            @Override
            public void transferring() {
            }

            @Override
            public void waiting() {
            }
        });
        synchronized (this) {
            current = stop;
            runner = started;
        }
        new Thread(() -> {
            boolean empty = started.run();
            boolean finish;
            synchronized (this) {
                finish = current == stop && !stop.get();
                if (finish) {
                    current = null;
                    runner = null;
                }
            }
            if (finish) {
                jobFinished(params, !empty);
            }
        }, "store-downloads").start();
        return true;
    }

    @Override
    public boolean onStopJob(JobParameters params) {
        StoreDownloadRunner stopped;
        synchronized (this) {
            if (current != null) {
                current.set(true);
                current = null;
            }
            stopped = runner;
            runner = null;
        }
        if (stopped != null) {
            stopped.wake();
        }
        return true;
    }
}
