using System.Net.Http;
using System.Security.Cryptography;
using System.Text;

namespace SecretGate;

internal static class Desktop
{
    private static Form Form(string title, int height = 430)
    {
        var form = new Form
        {
            Text = title, ClientSize = new Size(640, height), MinimumSize = new Size(460, 360),
            StartPosition = FormStartPosition.CenterScreen, MaximizeBox = false,
            Font = new Font("Segoe UI", 10), AutoScaleDimensions = new SizeF(96, 96),
            AutoScaleMode = AutoScaleMode.Dpi
        };
        var panel = new FlowLayoutPanel
        {
            Dock = DockStyle.Fill, FlowDirection = FlowDirection.TopDown, WrapContents = false,
            AutoScroll = true, Padding = new Padding(24)
        };
        form.Controls.Add(panel);
        panel.SizeChanged += (_, _) => ResizeRows(panel);
        return form;
    }
    private static void ResizeRows(FlowLayoutPanel panel)
    {
        int width = Math.Max(180, panel.ClientSize.Width - panel.Padding.Horizontal - SystemInformation.VerticalScrollBarWidth - 8);
        foreach (Control control in panel.Controls)
        {
            if (control is Label) control.MaximumSize = new Size(width, 0);
            else if (control is TextBox or ListBox) control.Width = width;
        }
    }
    private static void Add(Form form, Control control)
    {
        var panel = (FlowLayoutPanel)form.Controls[0];
        control.Margin = new Padding(0, 0, 0, control is Label ? 8 : 18);
        panel.Controls.Add(control); ResizeRows(panel);
    }
    private static Label Label(Form f, string text)
    { var c = new Label { Text = text, AutoSize = true }; Add(f, c); return c; }
    private static TextBox Box(Form f, bool password = false)
    { var c = new TextBox { UseSystemPasswordChar = password }; Add(f, c); return c; }
    private static Button Button(Form f, string text)
    { var c = new Button { Text = text, AutoSize = true, Padding = new Padding(16, 8, 16, 8), MinimumSize = new Size(240, 0) }; Add(f, c); return c; }
    private static void Error(Form owner, Exception e)
    {
        var message = e switch
        {
            GateException or ArgumentException => e.Message,
            HttpRequestException => "The local SecretGate API is not reachable. Close this window and run SecretGate.exe unlock to start it again.",
            TaskCanceledException => "The local SecretGate API timed out. Please retry.",
            _ => "Operation failed. No secret values were displayed or logged."
        };
        MessageBox.Show(owner, message, "SecretGate", MessageBoxButtons.OK, MessageBoxIcon.Warning);
    }
    internal static bool Setup()
    {
        if (File.Exists(Program.DbPath)) throw new InvalidOperationException("A database already exists. Setup will not overwrite it.");
        using var form = Form("SecretGate — first-time setup", 620);
        Label(form, "Create a master password (at least 16 characters). Keep it offline.");
        var password = Box(form, true);
        Label(form, "Confirm master password"); var confirm = Box(form, true);
        Label(form, "In Google Authenticator: + → Enter a setup key.\nAccount: SecretGate. Type: Time based. Enter the enrollment key below.");
        string seed = Crypto.NewSeed();
        var enrollment = Box(form); enrollment.Text = seed; enrollment.ReadOnly = true;
        Label(form, "This enrollment key is shown only here. Never paste it into agent chat.");
        Label(form, "Enter the six-digit code from Google Authenticator");
        var code = Box(form, true); code.MaxLength = 6;
        Label(form, "The database encrypts names and values. It cannot recover a forgotten\nmaster password. Existing files are not imported or deleted by setup.");
        var button = Button(form, "Create encrypted database");
        bool success = false;
        button.Click += (_, _) =>
        {
            button.Enabled = false;
            try
            {
                if (password.Text != confirm.Text) throw new ArgumentException("Passwords do not match.");
                Vault.Create(Program.DbPath, password.Text, seed, code.Text, DateTimeOffset.UtcNow);
                success = true; form.Close();
            }
            catch (Exception e) { Error(form, e); button.Enabled = true; }
        };
        form.AcceptButton = button;
        form.ShowDialog(); password.Clear(); confirm.Clear(); code.Clear(); enrollment.Clear();
        return success;
    }
    internal static UnlockResult? Unlock()
    {
        var health = Client.Request<HealthResult>(HttpMethod.Get, "/health").GetAwaiter().GetResult();
        using var form = Form("SecretGate — approve temporary access", 470);
        Label(form, "Approve read access for local clients on this Windows account.\nNew approval revokes the previous session. Maximum: one hour.");
        TextBox? password = null;
        if (health.RequiresMasterPassword)
        {
            Label(form, "Master password — required once after restart or seal");
            password = Box(form, true);
        }
        else Label(form, "The app remembers the encryption key in memory. Only a fresh Google code is needed.");
        Label(form, "Fresh Google Authenticator code"); var code = Box(form, true); code.MaxLength = 6;
        Label(form, "Access duration (minutes)");
        var duration = new NumericUpDown { Width = 100, Minimum = 1, Maximum = 60, Value = 60 };
        Add(form, duration);
        var button = Button(form, "Approve access");
        UnlockResult? result = null;
        button.Click += async (_, _) =>
        {
            button.Enabled = false;
            try
            {
                result = await Client.Request<UnlockResult>(HttpMethod.Post, "/v1/unlock", body:
                    new UnlockRequest(password?.Text ?? "", code.Text, (int)duration.Value));
                Client.Save(result); form.Close();
            }
            catch (Exception e) { Error(form, e); button.Enabled = true; code.Clear(); }
        };
        form.AcceptButton = button;
        form.ShowDialog(); password?.Clear(); code.Clear();
        return result;
    }
    internal static void Manage(UnlockResult session)
    {
        using var form = Form("SecretGate — add or import secrets", 510);
        Label(form, "Secret values are masked and are never displayed after saving.");
        Label(form, "Name (example: example.secret)"); var name = Box(form);
        Label(form, "Secret value"); var value = Box(form, true);
        var save = Button(form, "Save secret");
        var import = Button(form, "Import UTF-8 text files…");
        var list = Button(form, "List secret names");
        var names = new ListBox { Height = 130, Visible = false };
        Add(form, names);
        list.Click += async (_, _) =>
        {
            list.Enabled = false;
            try
            {
                var result = await Client.Request<NamesResult>(HttpMethod.Get, "/v1/secrets", session.Token);
                names.Items.Clear(); names.Items.AddRange(result.Names); names.Visible = true;
            }
            catch (Exception e) { Error(form, e); }
            finally { list.Enabled = true; }
        };
        Label(form, "Import copies files into the encrypted database and verifies each copy.\nOriginal plaintext files remain until you remove or protect them yourself.\nNever store the master password or recovery material beside the app.");
        save.Click += async (_, _) =>
        {
            save.Enabled = false;
            try
            {
                Vault.ValidateName(name.Text);
                await Client.Request<object>(HttpMethod.Put, "/v1/secrets/" + Uri.EscapeDataString(name.Text),
                    session.AdminToken, new SecretRequest(value.Text));
                value.Clear(); MessageBox.Show(form, "Saved. Secret value was not displayed.", "SecretGate");
            }
            catch (Exception e) { Error(form, e); }
            finally { save.Enabled = true; }
        };
        import.Click += async (_, _) =>
        {
            using var picker = new OpenFileDialog { Title = "Choose plaintext secret files to encrypt", Multiselect = true };
            if (picker.ShowDialog(form) != DialogResult.OK) return;
            import.Enabled = false; int count = 0;
            try
            {
                foreach (string path in picker.FileNames)
                {
                    string key = Path.GetFileName(path); Vault.ValidateName(key);
                    if (new FileInfo(path).Length > 1_048_576) throw new ArgumentException("A selected file exceeds 1 MiB.");
                    string text = File.ReadAllText(path, new UTF8Encoding(false, true));
                    await Client.Request<object>(HttpMethod.Put, "/v1/secrets/" + Uri.EscapeDataString(key), session.AdminToken, new SecretRequest(text));
                    var check = await Client.Request<ReadResult>(HttpMethod.Get, "/v1/secrets/" + Uri.EscapeDataString(key), session.AdminToken);
                    if (!string.Equals(check.Value, text, StringComparison.Ordinal)) throw new CryptographicException("Verification failed.");
                    count++;
                }
                MessageBox.Show(form, $"Imported and verified {count} file(s). Originals still exist. No values were displayed.", "SecretGate");
            }
            catch (Exception e) { Error(form, e); }
            finally { import.Enabled = true; }
        };
        form.ShowDialog(); value.Clear();
    }
    internal static int TestLayout()
    {
        // Synthetic labels only. Never open or inspect a real setup/unlock dialog.
        foreach (float scale in new[] { 1f, 1.5f, 2f })
        {
            using var form = Form("Synthetic layout check", 620);
            Label(form, "First label with enough words to wrap when the window is narrow.");
            Box(form, true);
            Label(form, "Second label\nwith a second line");
            Box(form, true);
            Label(form, "Third label");
            Add(form, new NumericUpDown());
            Button(form, "Synthetic button");
            form.CreateControl(); form.Scale(new SizeF(scale, scale)); form.PerformLayout();
            var panel = (FlowLayoutPanel)form.Controls[0];
            ResizeRows(panel); panel.PerformLayout();
            for (int i = 0; i < panel.Controls.Count; i++)
            {
                var control = panel.Controls[i];
                if (control is Label label && label.Height < label.PreferredHeight)
                    throw new InvalidOperationException("A synthetic label was clipped.");
                for (int j = i + 1; j < panel.Controls.Count; j++)
                    if (control.Bounds.IntersectsWith(panel.Controls[j].Bounds))
                        throw new InvalidOperationException("Synthetic layout controls overlap.");
            }
            Console.WriteLine($"PASS: synthetic stacked layout at {scale * 100:0}% scale.");
        }
        return 0;
    }
}
