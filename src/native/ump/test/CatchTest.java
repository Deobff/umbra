public final class CatchTest {
    public static void main(String[] args) {
        try {
            throw new RuntimeException("boom");
        } catch (RuntimeException e) {
            System.out.println("caught");
        }
    }
}
