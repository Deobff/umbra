public final class VirtTest {
    int x;
    int get() { return x; }
    public static void main(String[] args) {
        VirtTest o = new VirtTest();
        o.x = 7;
        System.out.println(o.get());
    }
}
