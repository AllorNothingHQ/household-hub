package core

import (
	"testing"
)

// Tests for the 2026-12-31 review. All names, addresses and amounts are made up.

const atmCSV = "Date,Description,Amount\n11/20/2026,ATM WITHDRAWAL A,-20.00\n11/21/2026,ATM WITHDRAWAL B,-20.00\n"

func parsed(t *testing.T, csv string) *Parsed {
	t.Helper()
	p, err := ParseStatement([]byte(csv), nil)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func addManual(t *testing.T, s *Store, uid, acc int64, date string, cents int64) *Transaction {
	t.Helper()
	m := Transaction{Date: date, AmountCents: cents, AccountID: &acc, Payee: "Cash"}
	if err := s.SaveTransaction(uid, &m); err != nil {
		t.Fatal(err)
	}
	return &m
}

func txCount(s *Store, uid int64) int {
	txs, _ := s.ListTransactions(uid, TxFilter{})
	return len(txs)
}

func TestOneEntryAbsorbsOneImportedRow(t *testing.T) {
	s, u, acc := setupFin(t)
	addManual(t, s, u.ID, acc, "2026-11-20", -2000)
	if c := s.PreviewImport(acc, parsed(t, atmCSV)); c["match"] != 1 || c["new"] != 1 {
		t.Errorf("preview %v, want 1 match and 1 new", c)
	}
	c, err := s.CommitImport(u.ID, acc, parsed(t, atmCSV), false)
	if err != nil || c["matched"] != 1 || c["added"] != 1 {
		t.Errorf("import %v %v, want 1 matched and 1 added", c, err)
	}
	if accs, _ := s.ListAccounts(u.ID); accs[0].BalanceCents != -4000 {
		t.Errorf("balance %d, want -4000", accs[0].BalanceCents)
	}
	if c, _ := s.CommitImport(u.ID, acc, parsed(t, atmCSV), false); c["duplicate"] != 2 {
		t.Errorf("same file again %v, want 2 duplicates", c)
	}
}

func TestAutopayEntryAbsorbsOneImportedRow(t *testing.T) {
	s, u, acc := setupFin(t)
	b := Bill{Name: "Streamy", AmountCents: 2000, StartDate: "2026-11-20", Freq: "monthly", Autopay: true, AccountID: &acc}
	s.SaveBill(u.ID, &b)
	s.RunReminders(at("2026-11-21T09:00"), nil)
	if c, _ := s.CommitImport(u.ID, acc, parsed(t, atmCSV), false); c["matched"] != 1 || c["added"] != 1 {
		t.Errorf("import %v, want 1 matched and 1 added", c)
	}
}

// Rows and emails without an id leave no id behind, but still use the entry up.
func TestRowsWithoutIDAbsorbOnce(t *testing.T) {
	s, u, acc := setupFin(t)
	addManual(t, s, u.ID, acc, "2026-11-20", -2000)
	for _, src := range []string{"import", "email"} {
		var got []string
		for i := 0; i < 2; i++ {
			tx := Transaction{Date: "2026-11-20", AmountCents: -2000, AccountID: &acc, Payee: "ATM", Source: src}
			st, err := s.AddImported(u.ID, &tx)
			if err != nil {
				t.Fatal(err)
			}
			got = append(got, st)
		}
		if src == "import" && (got[0] != "matched" || got[1] != "added") {
			t.Errorf("%s: %v", src, got)
		}
		if src == "email" && (got[0] != "matched" || got[1] != "matched") { // one per entry: the manual and the imported one
			t.Errorf("%s: %v", src, got)
		}
	}
	tx := Transaction{Date: "2026-11-20", AmountCents: -2000, AccountID: &acc, Payee: "ATM", Source: "email"}
	if st, _ := s.AddImported(u.ID, &tx); st != "added" {
		t.Errorf("third email: %s, want added", st)
	}
}

// An email and a bank row can carry different ids for one payment: still one entry, also when the file comes again.
func TestEmailThenBankRowIsOneEntry(t *testing.T) {
	s, u, acc := setupFin(t)
	m := addManual(t, s, u.ID, acc, "2026-11-20", -2000)
	for _, x := range [][3]string{{"email", "REF1", "matched"}, {"import", "BANK1", "matched"}, {"import", "BANK1", "duplicate"}, {"email", "REF1", "duplicate"}, {"import", "BANK2", "added"}} {
		tx := Transaction{Date: "2026-11-20", AmountCents: -2000, AccountID: &acc, Payee: "ATM", Source: x[0], ExternalID: x[1]}
		if st, err := s.AddImported(u.ID, &tx); err != nil || st != x[2] {
			t.Errorf("%v: got %s %v", x, st, err)
		}
	}
	// deleted and restored, the entry still knows both ids
	if err := s.DeleteTransaction(u.ID, m.ID); err != nil {
		t.Fatal(err)
	}
	tr, _ := s.ListTrash(u)
	if _, err := s.RestoreTrash(u, tr[0].ID); err != nil {
		t.Fatal(err)
	}
	tx := Transaction{Date: "2026-11-20", AmountCents: -2000, AccountID: &acc, Payee: "ATM", Source: "import", ExternalID: "BANK1"}
	if st, _ := s.AddImported(u.ID, &tx); st != "duplicate" {
		t.Errorf("after restore: %s", st)
	}
}

// A typed transaction ID belongs to its own row, whatever the order of the file.
func TestTypedIDIsKeptForItsRow(t *testing.T) {
	s, u, acc := setupFin(t)
	m := Transaction{Date: "2026-11-20", AmountCents: -2000, AccountID: &acc, Payee: "Cash", ExternalID: "ROW2"}
	s.SaveTransaction(u.ID, &m)
	csv := "Date,Description,Amount,Transaction Number,ID\n11/20/2026,ATM A,-20.00,,ROW1\n11/20/2026,ATM B,-20.00,,ROW2\n"
	if c := s.PreviewImport(acc, parsed(t, csv)); c["new"] != 1 || c["duplicate"] != 1 {
		t.Errorf("preview %v", c)
	}
	if c, _ := s.CommitImport(u.ID, acc, parsed(t, csv), false); c["added"] != 1 || c["duplicate"] != 1 {
		t.Errorf("import %v", c)
	}
}

// Data from before the fix: an entry that carries an imported row's id is used up, so importing the old statement
// again brings back the row that was skipped. Nothing is changed by the upgrade itself.
func TestOldStatementShowsSkippedRow(t *testing.T) {
	path := openAtVersion(t, 14)
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	rows := parsed(t, "Date,Description,Amount\n11/01/2026,ATM A,-5.00\n11/02/2026,ATM B,-5.00\n")
	s.DB.Exec(`UPDATE transactions SET external_id=? WHERE id=1`, rows.Rows[0].ExternalID)
	if c := s.PreviewImport(1, rows); c["duplicate"] != 1 || c["new"] != 1 {
		t.Errorf("preview %v, want the skipped row as new", c)
	}
	// an entry stamped by an email is still free for its bank row
	s.DB.Exec(`UPDATE transactions SET external_id='REF1' WHERE id=1`)
	s.DB.Exec(`INSERT INTO email_items(message_id,received,status,ref,transaction_id) VALUES('<o1>','2026-11-01','matched','REF1',1)`)
	if c := s.PreviewImport(1, rows); c["match"] != 1 || c["new"] != 1 {
		t.Errorf("preview after an email match %v", c)
	}
}
