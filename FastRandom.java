/**
 * High-performance Random Number Generator based on the Complementary Multiply-with-Carry (CMWC) 
 * algorithm used in advanced C flooders. Significant speed improvement over java.util.Random.
 */
public class FastRandom {
    private final int[] Q = new int[4096];
    private int c = 362436;
    private int i = 4095;

    public FastRandom() {
        long x = System.currentTimeMillis();
        Q[0] = (int) x;
        Q[1] = (int) (x + 0x9e3779b9);
        Q[2] = (int) (x + 0x9e3779b9 + 0x9e3779b9);
        for (int j = 3; j < 4096; j++)
            Q[j] = Q[j - 3] ^ Q[j - 2] ^ 0x9e3779b9 ^ j;
    }

    public int nextInt() {
        long t, a = 18782L;
        i = (i + 1) & 4095;
        t = a * (Q[i] & 0xFFFFFFFFL) + c;
        c = (int) (t >> 32);
        int x = (int) (t + c);
        if (Integer.compareUnsigned(x, c) < 0) {
            x++;
            c++;
        }
        return (Q[i] = 0xfffffffe - x);
    }

    public void nextBytes(byte[] bytes) {
        for (int j = 0; j < bytes.length; j++) {
            bytes[j] = (byte) nextInt();
        }
    }
}
