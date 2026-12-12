class Base {
    int x;
    int value() { return x; }
}
class Derived extends Base {
    int value() { return x + 1; }
}
public final class MultiTest {
    public static void main(String[] args) {
        Base b = new Derived();
        b.x = 41;
        System.out.println(b.value());
    }
}
