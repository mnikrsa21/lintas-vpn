package app.lintas.core;

public final class NativeCore {
    private static final boolean LOADED;

    static {
        boolean loaded = false;
        try {
            System.loadLibrary("lintas_core");
            loaded = true;
        } catch (UnsatisfiedLinkError ignored) {
            loaded = false;
        }
        LOADED = loaded;
    }

    private NativeCore() {
    }

    public static boolean isAvailable() {
        return LOADED;
    }

    public static native long start(int tunFd);

    public static native long startWireGuard(
            int tunFd,
            int udpFd,
            byte[] privateKey,
            byte[] peerPublicKey,
            byte[] reserved,
            String peerAddress,
            int peerPort,
            String dnsResolvers,
            String dnsLocalAddress,
            boolean dnsCacheEnabled
    );

    public static native long startMasque(
            int tunFd,
            int udpFd,
            String certPath,
            String keyPath,
            String peerAddress,
            int peerPort,
            String localAddress,
            int localPort,
            String sni,
            String endpointPublicKeyPem,
            String dnsResolvers,
            String dnsLocalAddress,
            boolean dnsCacheEnabled
    );

    public static native long startSsh(
            int tunFd,
            int tcpFd,
            String sshHost,
            int sshPort,
            String sshUser,
            String sshPassword,
            String sshKeyPem,
            String hostKeyPin,
            String proxyKind,
            String proxyHost,
            int proxyPort,
            String proxyUsername,
            String proxyPassword,
            String payload,
            String localIpv4,
            int mtu
    );

    public static native void stop(long handle);

    public static native boolean isRunning(long handle);

    public static native String lastError(long handle);

    public static native long[] stats(long handle);
}
