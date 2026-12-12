public final class RefArrayTest {
    int x;
    public static void main(String[] args) {
        RefArrayTest[] a = new RefArrayTest[2];
        RefArrayTest v = new RefArrayTest();
        v.x = 5;
        a[0] = v;
        System.out.println(a[0].x);
    }
}
