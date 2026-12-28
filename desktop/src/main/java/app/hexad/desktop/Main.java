package app.hexad.desktop;

/** Starts the window, or the command line if there are arguments. */
public final class Main {
    public static final String NAME = "Hexad";

    private Main() { }

    public static void main(String[] args) {
        preferSystemRandom();
        // The Windows launcher passes arguments this way because java.exe cannot take every Unicode file name.
        String passed = System.getenv("HEXAD_ARGS");
        if (args.length == 0 && passed != null && !passed.isEmpty()) args = passed.split("\n", -1);
        // A single existing file comes from "open with" or a double click, so it belongs in the window.
        boolean file = args.length == 1 && new java.io.File(args[0]).isFile();
        if (args.length > 0 && !file) System.exit(Cli.run(args));
        if (java.awt.GraphicsEnvironment.isHeadless()) {
            System.err.print(Cli.HELP);
            System.exit(2);
        }
        MainWindow.start(file ? java.util.List.of(new java.io.File(args[0])) : java.util.List.of());
    }

    /**
     * On Windows Java's own generator comes first and is only seeded by the system. Moving Microsoft's provider to
     * the front makes every new SecureRandom read from the system generator, as Java does by itself on Linux.
     */
    private static void preferSystemRandom() {
        java.security.Provider ms = java.security.Security.getProvider("SunMSCAPI");
        if (ms == null) return;
        java.security.Security.removeProvider(ms.getName());
        java.security.Security.insertProviderAt(ms, 1);
    }
}
