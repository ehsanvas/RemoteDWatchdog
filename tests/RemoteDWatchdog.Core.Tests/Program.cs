using RemoteDWatchdog.Core;

var tests = new (string Name, Action Run)[]
{
    ("Portless wrong passwords appear and block on attempt eleven", PasswordThreshold),
    ("Portless unknown accounts still count", UnknownAccount),
    ("Unconfirmed or ambiguous network failures do not count", UnconfirmedFailures),
    ("Overlapping scans do not count a failure twice", RepeatedScan),
    ("A TCP connection cannot confirm two portless failures", ConnectionClaim),
    ("Exempt IPs appear without accumulating failures", ExemptAddress),
    ("Transport from the previous scan can confirm a failure", PreviousScan),
    ("SQL 18456 must explicitly identify a password mismatch and a remote IP", SqlParsing),
    ("SQL counts once per IP and instance across restarts, separately from RDP", SqlThreshold),
    ("SQL respects expiry, exemptions, resets and absent instances", SqlFilters)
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

static void SqlParsing()
{
    var instances = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
        { ["MSSQL$SQLEXPRESS"] = "sqlservr.exe", ["MSSQLSERVER"] = "sqlservr.exe" };
    const string reason = " Reason: Password did not match that for the login provided.";
    SqlFailure? Parse(string client, string message = reason, string provider = "MSSQL$SQLEXPRESS") =>
        SqlGuard.Parse(10, Start(), provider, ["demo", message, $" [CLIENT: {client}]"], instances);
    Check(Parse("::ffff:192.0.2.10") is { Ip: "192.0.2.10", Account: "demo" }, "Mapped address lost.");
    Check(Parse("2001:db8::1", provider: "MSSQLSERVER")?.Ip == "2001:db8::1", "Default SQL/IPv6 missed.");
    foreach (var address in new[] { "", "<local machine>", "127.0.0.1", "::1", "0.0.0.0", "123", "bad" })
        Check(Parse(address) is null, "Invalid SQL client accepted.");
    Check(Parse("192.0.2.10", provider: "MSSQL$OTHER") is null, "Uninstalled SQL provider accepted.");
    Check(Parse("192.0.2.10", "Reason: Server is configured for Integrated authentication only.") is null &&
          Parse("192.0.2.10", "Reason: Could not find a login matching the name provided.") is null &&
          SqlGuard.Parse(1, Start(), "MSSQLSERVER", [reason, "Unknown login", "[CLIENT: 192.0.2.10]"], instances) is null,
          "Other login failures or login-name content triggered a SQL block.");
}

static void SqlThreshold()
{
    var state = State();
    state.SqlInstances = ["MSSQLSERVER", "MSSQL$DEV"];
    var now = Start().AddSeconds(15);
    var events = Enumerable.Range(1, 11).Select(i =>
        new SqlFailure(i, Start().AddSeconds(i), "MSSQLSERVER", "192.0.2.10", $"user{i}")).ToArray();
    var exempt = new HashSet<string>();
    SqlGuard.Process(state, events[..10], exempt, now, 15);
    state = System.Text.Json.JsonSerializer.Deserialize<GuardState>(
        System.Text.Json.JsonSerializer.Serialize(state))!;
    SqlGuard.Process(state, [.. events[..10], events[0] with { Record = 12, Instance = "MSSQL$DEV" },
        events[1] with { Record = 13, Ip = "192.0.2.11" }], exempt, now, 15);
    Check(state.Blocks.Count == 0 && state.SqlFailures["MSSQLSERVER"]["192.0.2.10"].Count == 10,
        "Duplicate events, IPs or instances were combined.");
    SqlGuard.Process(state, events, exempt, now, 15);
    var block = state.Blocks.Single();
    Check(block.SqlInstance == "MSSQLSERVER" && block.Ip == "192.0.2.10" && block.UntilUtc == now.AddHours(24)
        && !block.Applied && state.Recent.Count == 10 && state.Recent[0].Account == "user11",
        "Incorrect SQL block or recent events.");
    Process(state, [Tcp(20, 16)], [Auth(20, 16.1)], 17);
    Check(state.Failures["192.0.2.10"].Count == 1, "SQL block suppressed RDP counting.");
    SqlGuard.Process(state, [events[0] with { Record = 14 }], exempt, now, 15);
    Check(state.Blocks.Count == 1 && !state.SqlFailures["MSSQLSERVER"].ContainsKey(block.Ip),
        "Active SQL block was extended or counted again.");
}

static void SqlFilters()
{
    var state = State();
    var now = Start().AddMinutes(20);
    var item = new SqlFailure(1, now, "MSSQLSERVER", "192.0.2.10", "demo");
    var exempt = new HashSet<string>();
    SqlGuard.Process(state, [item], exempt, now, 15);
    Check(state.Recent.Count == 0, "SQL events accepted without a registered instance.");
    state.SqlInstances = [item.Instance];
    state.Blocks.Add(new RdpBlock(Guid.NewGuid(), item.Ip, now.AddHours(1)));
    SqlGuard.Process(state, [item, item with { Record = 2, Utc = Start() }], exempt, now, 15);
    Check(state.SqlFailures[item.Instance][item.Ip].Count == 1, "RDP block or stale failure affected SQL.");
    SqlGuard.Process(state, [], exempt, now.AddMinutes(16), 15);
    Check(state.SqlFailures[item.Instance].Count == 0, "Expired failures still count.");
    state.ResetUtc = now;
    SqlGuard.Process(state, [item with { Record = 3 }], exempt, now, 15);
    Check(state.SqlFailures[item.Instance].Count == 0, "Reset replayed old events.");
    SqlGuard.Process(state, [item with { Record = 4, Utc = now.AddSeconds(1) }],
        new HashSet<string> { item.Ip }, now.AddSeconds(2), 15);
    Check(state.SqlFailures[item.Instance].Count == 0 && state.Recent[0].SqlInstance == item.Instance,
        "Exempt SQL events must remain visible without counting.");
}
