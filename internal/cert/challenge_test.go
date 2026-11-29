package cert

import (
	"errors"
	"testing"
)

type fakeChallengeStore struct {
	set   map[string]string
	err   error
	calls int
}

func (f *fakeChallengeStore) Set(token, keyAuth string) error {
	f.calls++
	if f.err != nil {
		return f.err
	}
	if f.set == nil {
		f.set = map[string]string{}
	}
	f.set[token] = keyAuth
	return nil
}

func TestRegisterChallengeDelegatesToStore(t *testing.T) {
	store := &fakeChallengeStore{}
	m := &Manager{ChallengeStore: store}
	if err := m.RegisterChallenge("tok-1_x", "tok-1_x.keyauth"); err != nil {
		t.Fatal(err)
	}
	if store.calls != 1 || store.set["tok-1_x"] != "tok-1_x.keyauth" {
		t.Fatalf("store not called with token: calls=%d set=%v", store.calls, store.set)
	}
}

func TestRegisterChallengeFailsClosedWithoutStore(t *testing.T) {
	m := &Manager{}
	err := m.RegisterChallenge("tok-1", "tok-1.keyauth")
	if err == nil {
		t.Fatal("expected an error with no challenge store wired")
	}
}

func TestRegisterChallengePropagatesStoreError(t *testing.T) {
	want := errors.New("store refused token")
	m := &Manager{ChallengeStore: &fakeChallengeStore{err: want}}
	if err := m.RegisterChallenge("tok-1", "x"); !errors.Is(err, want) {
		t.Fatalf("err = %v, want %v", err, want)
	}
}
