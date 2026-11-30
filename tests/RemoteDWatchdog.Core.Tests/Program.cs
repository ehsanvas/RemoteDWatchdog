using RemoteDWatchdog.Core;

var tests = new (string Name, Action Run)[]
{
    ("Portless wrong passwords appear and block on attempt eleven", PasswordThreshold),
    ("Portless unknown accounts still count", UnknownAccount),
    ("Unconfirmed or ambiguous network failures do not count", UnconfirmedFailures),
    ("Overlapping scans do not count a failure twice", RepeatedScan),
    ("A TCP connection cannot confirm two portless failures", ConnectionClaim),
    ("Exempt IPs appear without accumulating failures", ExemptAddress),
    ("Transport from the previous scan can confirm a failure", PreviousScan)
};
foreach (var test in tests)
{
    test.Run();
    Console.WriteLine($"PASS: {test.Name}");
}
Console.WriteLine($"Passed {tests.Length} regression checks.");

static DateTimeOffset Start() => new(2026, 1, 1, 0, 0, 0, TimeSpan.Zero);
static TransportEvent Tcp(int number, double seconds = 0, string ip = "192.0.2.10") =>
    new(number, Start().AddSeconds(seconds), $"{ip}:{50000 + number}");
static AuthEvent Auth(int number, double seconds = 0.1, bool unknown = false) =>
    new(number, Start().AddSeconds(seconds), 4625, 3, "192.0.2.10", 0,
        "test-user", !unknown, unknown);
static GuardState State() => GuardState.Start(Start().AddSeconds(-1));
static void Process(GuardState state, TransportEvent[] transport, AuthEvent[] auth,
    double seconds = 1, bool exempt = false) => GuardEngine.Process(state, transport, auth,
        new GuardSettings(), new HashSet<string>(exempt ? ["192.0.2.10"] : []), Start().AddSeconds(seconds));
static void Check(bool condition, string message)
{
    if (!condition) throw new InvalidOperationException(message);
}
static void PasswordThreshold()
{
    var state = State();
    for (var attempt = 1; attempt <= 11; attempt++)
    {
        Process(state, [Tcp(attempt, attempt * 3)], [Auth(attempt, attempt * 3 + 0.1)], attempt * 3 + 1);
        Check(state.Recent.Count == Math.Min(attempt, 10), "Failure is missing from the recent list.");
        Check(state.Recent.All(r => r.Account == "test-user" && r.Result == "Wrong password"),
            "Recent list must show the account and wrong-password result.");
        if (attempt <= 10)
        {
            Check(state.Blocks.Count == 0, "Blocked before exceeding the configured threshold.");
            Check(state.Failures["192.0.2.10"].Count == attempt, "Incorrect failure count.");
        }
    }
    Check(state.Blocks.Count == 1 && state.Blocks[0].Ip == "192.0.2.10", "Eleventh failure must block.");
}
static void UnknownAccount()
{
    var state = State();
    Process(state, [Tcp(1)], [Auth(1, unknown: true)]);
    Check(state.Failures["192.0.2.10"].Count == 1 && state.Recent.Single().Result == "Unknown account",
        "Unknown-account handling regressed.");
}
static void UnconfirmedFailures()
{
    foreach (var transport in new TransportEvent[][]
    {
        [], [Tcp(1, ip: "192.0.2.11")], [Tcp(1, -2)], [Tcp(1, 0.5)], [Tcp(1), Tcp(2)]
    })
    {
        var state = State();
        Process(state, transport, [Auth(1)]);
        Check(state.Recent.Count == 0 && state.Failures.Count == 0 && state.Blocks.Count == 0,
            "An unconfirmed or ambiguous network failure was treated as RDP.");
    }
}
static void RepeatedScan()
{
    var state = State();
    Process(state, [Tcp(1)], [Auth(1)]);
    Process(state, [Tcp(1)], [Auth(1)], 6);
    Check(state.Failures["192.0.2.10"].Count == 1 && state.Recent.Count == 1,
        "An overlapping scan counted the same failure twice.");
}
static void ConnectionClaim()
{
    var state = State();
    Process(state, [Tcp(1)], [Auth(1), Auth(2, 0.2)]);
    Check(state.Failures["192.0.2.10"].Count == 1, "A connection was reused to infer another failure.");
}
static void ExemptAddress()
{
    var state = State();
    Process(state, [Tcp(1)], [Auth(1)], exempt: true);
    Check(state.Recent.Count == 1 && state.Failures.Count == 0 && state.Blocks.Count == 0,
        "Exempt addresses must remain visible without counting toward a block.");
}
static void PreviousScan()
{
    var state = State();
    Process(state, [Tcp(1)], [], 0.05);
    Process(state, [], [Auth(1)], 1);
    Check(state.Failures["192.0.2.10"].Count == 1 && state.Recent.Count == 1,
        "The connection from the previous scan was lost.");
}
