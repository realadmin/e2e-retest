package org.e2eretest.app;

import android.app.*;
import android.content.Intent;
import android.os.IBinder;

public class TestService extends Service {
    @Override public int onStartCommand(Intent intent, int flags, int startId) {
        NotificationManager nm = (NotificationManager) getSystemService(NOTIFICATION_SERVICE);
        nm.createNotificationChannel(new NotificationChannel(
            "e2e", "优选测速", NotificationManager.IMPORTANCE_LOW));
        Notification n = new Notification.Builder(this, "e2e")
            .setContentTitle("优选端到端复测")
            .setContentText("测速进行中")
            .setSmallIcon(android.R.drawable.stat_sys_download)
            .build();
        startForeground(1, n);
        return START_STICKY;
    }
    @Override public IBinder onBind(Intent intent) { return null; }
}
