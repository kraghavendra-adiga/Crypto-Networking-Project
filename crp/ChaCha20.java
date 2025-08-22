package crp;

import java.util.Arrays;

public class ChaCha20 {
    private static final int STATE_SIZE = 16;
    private static final int[] SIGMA = {
            0x61707865, 0x3320646e, 0x79622d32, 0x6b206574
    };

    public byte[] encrypt(byte[] plaintext, byte[] key, byte[] nonce) {
        return chacha20BlockXOR(plaintext, key, nonce, 0);
    }

    public byte[] decrypt(byte[] ciphertext, byte[] key, byte[] nonce) {
        return chacha20BlockXOR(ciphertext, key, nonce, 0);
    }

    private byte[] chacha20BlockXOR(byte[] input, byte[] key, byte[] nonce, int counter) {
        int blocks = (input.length + 63) / 64;
        byte[] output = new byte[input.length];

        for (int i = 0; i < blocks; i++) {
            int[] block = chacha20Block(key, nonce, counter + i);
            int blockSize = Math.min(64, input.length - i * 64);
            for (int j = 0; j < blockSize; j++) {
                output[i * 64 + j] = (byte) (input[i * 64 + j] ^ ((block[j / 4] >>> (8 * (j % 4))) & 0xff));
            }
        }
        return output;
    }

    private int[] chacha20Block(byte[] key, byte[] nonce, int counter) {
        int[] state = new int[STATE_SIZE];
        System.arraycopy(SIGMA, 0, state, 0, 4);
        for (int i = 0; i < 8; i++) {
            state[4 + i] = littleEndianToInt(key, i * 4);
        }
        state[12] = counter;
        state[13] = littleEndianToInt(nonce, 0);
        state[14] = littleEndianToInt(nonce, 4);
        state[15] = littleEndianToInt(nonce, 8);

        int[] workingState = Arrays.copyOf(state, STATE_SIZE);
        for (int i = 0; i < 10; i++) {
            quarterRound(workingState, 0, 4, 8, 12);
            quarterRound(workingState, 1, 5, 9, 13);
            quarterRound(workingState, 2, 6, 10, 14);
            quarterRound(workingState, 3, 7, 11, 15);
            quarterRound(workingState, 0, 5, 10, 15);
            quarterRound(workingState, 1, 6, 11, 12);
            quarterRound(workingState, 2, 7, 8, 13);
            quarterRound(workingState, 3, 4, 9, 14);
        }

        for (int i = 0; i < STATE_SIZE; i++) {
            workingState[i] += state[i];
        }

        return workingState;
    }

    private void quarterRound(int[] state, int a, int b, int c, int d) {
        state[a] += state[b];
        state[d] = rotateLeft(state[d] ^ state[a], 16);
        state[c] += state[d];
        state[b] = rotateLeft(state[b] ^ state[c], 12);
        state[a] += state[b];
        state[d] = rotateLeft(state[d] ^ state[a], 8);
        state[c] += state[d];
        state[b] = rotateLeft(state[b] ^ state[c], 7);
    }

    private int rotateLeft(int value, int bits) {
        return (value << bits) | (value >>> (32 - bits));
    }

    private int littleEndianToInt(byte[] bs, int off) {
        return (bs[off] & 0xff) |
                ((bs[off + 1] & 0xff) << 8) |
                ((bs[off + 2] & 0xff) << 16) |
                ((bs[off + 3] & 0xff) << 24);
    }
}
