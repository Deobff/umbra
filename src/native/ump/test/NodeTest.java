public final class NodeTest {
    NodeTest next;
    int value;
    public static void main(String[] args) {
        NodeTest a = new NodeTest();
        NodeTest b = new NodeTest();
        a.next = b;
        b.value = 9;
        System.out.println(a.next.value);
    }
}
