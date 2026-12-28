package app.hexad.desktop;

/** Starts the window, or the command line if there are arguments. */
public final class Main {
    public static final String NAME = "Hexad";

    private Main() { }

    public static void main(String[] args) {
        if (args.length > 0) System.exit(Cli.run(args));
        System.err.println(Cli.HELP);
    }
}
