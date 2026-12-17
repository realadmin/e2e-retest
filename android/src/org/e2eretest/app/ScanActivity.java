package org.e2eretest.app;

import android.app.Activity;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.graphics.ImageFormat;
import android.hardware.camera2.*;
import android.media.Image;
import android.media.ImageReader;
import android.os.Bundle;
import android.os.Handler;
import android.os.HandlerThread;
import android.view.Surface;
import android.view.SurfaceHolder;
import android.view.SurfaceView;
import android.widget.FrameLayout;
import android.widget.TextView;
import android.graphics.Color;
import android.view.Gravity;
import com.google.zxing.*;
import com.google.zxing.common.HybridBinarizer;
import java.nio.ByteBuffer;
import java.util.*;

public class ScanActivity extends Activity {
    private CameraDevice camera;
    private CameraCaptureSession session;
    private ImageReader reader;
    private HandlerThread thread;
    private Handler handler;
    private volatile boolean done = false;
    private final MultiFormatReader qr = new MultiFormatReader();

    @Override protected void onCreate(Bundle b) {
        super.onCreate(b);
        qr.setHints(Collections.singletonMap(DecodeHintType.POSSIBLE_FORMATS,
            Collections.singletonList(BarcodeFormat.QR_CODE)));
        FrameLayout root = new FrameLayout(this);
        root.setBackgroundColor(Color.BLACK);
        SurfaceView preview = new SurfaceView(this);
        root.addView(preview, new FrameLayout.LayoutParams(-1, -1));
        TextView hint = new TextView(this);
        hint.setText("对准 vless / trojan 节点二维码\n扫码导入不经过剪贴板");
        hint.setTextColor(Color.WHITE);
        hint.setTextSize(16);
        hint.setGravity(Gravity.CENTER);
        FrameLayout.LayoutParams lp = new FrameLayout.LayoutParams(-1, -2);
        lp.gravity = Gravity.BOTTOM;
        lp.bottomMargin = 80;
        root.addView(hint, lp);
        setContentView(root);
        if (checkSelfPermission("android.permission.CAMERA") != PackageManager.PERMISSION_GRANTED) {
            requestPermissions(new String[]{"android.permission.CAMERA"}, 7);
        } else {
            preview.getHolder().addCallback(new SurfaceHolder.Callback() {
                public void surfaceCreated(SurfaceHolder h) { openCamera(h.getSurface()); }
                public void surfaceChanged(SurfaceHolder h, int f, int w, int ht) {}
                public void surfaceDestroyed(SurfaceHolder h) { closeCamera(); }
            });
        }
    }

    @Override public void onRequestPermissionsResult(int code, String[] perms, int[] res) {
        if (code == 7 && res.length > 0 && res[0] == PackageManager.PERMISSION_GRANTED) recreate();
        else finish();
    }

    private void openCamera(Surface previewSurface) {
        try {
            thread = new HandlerThread("scan");
            thread.start();
            handler = new Handler(thread.getLooper());
            CameraManager cm = (CameraManager) getSystemService(CAMERA_SERVICE);
            String id = null;
            for (String cid : cm.getCameraIdList()) {
                Integer facing = cm.getCameraCharacteristics(cid)
                    .get(CameraCharacteristics.LENS_FACING);
                if (facing != null && facing == CameraCharacteristics.LENS_FACING_BACK) { id = cid; break; }
            }
            if (id == null) id = cm.getCameraIdList()[0];
            reader = ImageReader.newInstance(1280, 720, ImageFormat.YUV_420_888, 2);
            reader.setOnImageAvailableListener(r -> {
                Image img = r.acquireLatestImage();
                if (img == null) return;
                try { if (!done) decode(img); } finally { img.close(); }
            }, handler);
            cm.openCamera(id, new CameraDevice.StateCallback() {
                public void onOpened(CameraDevice c) {
                    camera = c;
                    try {
                        List<Surface> surfaces = Arrays.asList(previewSurface, reader.getSurface());
                        c.createCaptureSession(surfaces, new CameraCaptureSession.StateCallback() {
                            public void onConfigured(CameraCaptureSession s) {
                                session = s;
                                try {
                                    CaptureRequest.Builder req =
                                        c.createCaptureRequest(CameraDevice.TEMPLATE_PREVIEW);
                                    req.addTarget(previewSurface);
                                    req.addTarget(reader.getSurface());
                                    req.set(CaptureRequest.CONTROL_AF_MODE,
                                        CaptureRequest.CONTROL_AF_MODE_CONTINUOUS_PICTURE);
                                    s.setRepeatingRequest(req.build(), null, handler);
                                } catch (Exception ignored) {}
                            }
                            public void onConfigureFailed(CameraCaptureSession s) {}
                        }, handler);
                    } catch (Exception ignored) {}
                }
                public void onDisconnected(CameraDevice c) { c.close(); }
                public void onError(CameraDevice c, int e) { c.close(); }
            }, handler);
        } catch (Exception e) { finish(); }
    }

    private void decode(Image img) {
        int w = img.getWidth(), h = img.getHeight();
        Image.Plane plane = img.getPlanes()[0];
        ByteBuffer buf = plane.getBuffer();
        int rowStride = plane.getRowStride();
        byte[] data = new byte[w * h];
        if (rowStride == w) {
            buf.get(data, 0, Math.min(data.length, buf.remaining()));
        } else {
            byte[] row = new byte[rowStride];
            for (int y = 0; y < h; y++) {
                int pos = y * rowStride;
                if (pos >= buf.limit()) break;
                buf.position(pos);
                int len = Math.min(rowStride, buf.remaining());
                buf.get(row, 0, len);
                System.arraycopy(row, 0, data, y * w, Math.min(w, len));
            }
        }
        PlanarYUVLuminanceSource src = new PlanarYUVLuminanceSource(data, w, h, 0, 0, w, h, false);
        try {
            Result result = qr.decodeWithState(new BinaryBitmap(new HybridBinarizer(src)));
            String text = result.getText().trim();
            if (text.startsWith("vless://") || text.startsWith("trojan://")) {
                done = true;
                Intent out = new Intent();
                out.putExtra("node_link", text);
                setResult(RESULT_OK, out);
                runOnUiThread(this::finish);
            }
        } catch (NotFoundException ignored) {
        } finally { qr.reset(); }
    }

    private void closeCamera() {
        try { if (session != null) session.close(); } catch (Exception ignored) {}
        try { if (camera != null) camera.close(); } catch (Exception ignored) {}
        try { if (reader != null) reader.close(); } catch (Exception ignored) {}
        if (thread != null) thread.quitSafely();
    }

    @Override protected void onPause() { super.onPause(); closeCamera(); }
}
