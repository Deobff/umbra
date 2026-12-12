public final class FeatureTest {
    int x;
    static int add(int a, int b) {
        return a + b;
    }
    public static void main(String[] args) {
        int[] a = new int[3];
        a[0] = 40;
        a[1] = 2;
        FeatureTest o = new FeatureTest();
        o.x = add(a[0], a[1]);
        System.out.println(o.x);
    }
}
