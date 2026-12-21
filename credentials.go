package main

import (
	"errors"

	"github.com/google/uuid"
)

// Revocations live outside revision history. A retired UUID points to the next
// UUID only for an explicit full reset. Names can be reused and are not IDs.
type revocations map[string]string

func credentialKey(value string) string {
	if id, err := uuid.Parse(value); err == nil {
		value = id.String()
	}
	return digest(value)
}

func (r revocations) check(users []User) error {
	for _, u := range users {
		for _, v := range []string{u.ID, u.Password, u.Token} {
			if _, retired := r[credentialKey(v)]; retired {
				return errors.New("配置包含已撤销的用户凭据，请刷新配置或重新生成")
			}
		}
	}
	return nil
}

func (r revocations) advance(old, next []User, reset bool) revocations {
	result := make(revocations, len(r))
	for k, v := range r {
		result[k] = v
	}
	active := map[string]bool{}
	byName := map[string]string{}
	for _, u := range next {
		byName[u.Name] = u.ID
		for _, v := range []string{u.ID, u.Password, u.Token} {
			active[credentialKey(v)] = true
		}
	}
	for _, u := range old {
		for _, v := range []string{u.ID, u.Password, u.Token} {
			k := credentialKey(v)
			if !active[k] {
				result[k] = ""
				if reset && v == u.ID {
					result[k] = credentialKey(byName[u.Name])
				}
			}
		}
	}
	return result
}

func (r revocations) resolve(key string) string {
	// Each reset generates a fresh UUID, so replacements form a forward chain.
	for r[key] != "" {
		key = r[key]
	}
	return key
}

// Late counters from the previous core still belong to the same customer.
// Keep offsets indexed by the original UUID so deltas are deduplicated.
func (c *Controller) billingID(id string) string {
	if len(c.retired) == 0 || len(id) == 0 || id[0] == '@' {
		return id
	}
	key := credentialKey(id)
	if _, retired := c.retired[key]; !retired {
		return id
	}
	target := c.retired.resolve(key)
	for _, u := range c.state.Spec.Users {
		if credentialKey(u.ID) == target {
			return u.ID
		}
	}
	return ""
}

func (u *User) reset() {
	u.ID = uuid.NewString()
	u.Token = token(32)
	u.Password = token(20)
}

// Historical settings must not undo revocation, re-enable suspended accounts,
// or transfer credentials to a different account with the same display name.
func (c *Controller) recoverUsers(spec *Spec, usage Usage) {
	current := map[string]User{}
	for _, u := range c.state.Spec.Users {
		current[credentialKey(u.ID)] = u
	}
	for j := range spec.Users {
		u := &spec.Users[j]
		old := u.ID
		key := c.retired.resolve(credentialKey(old))
		if live, ok := current[key]; ok {
			u.ID, u.Token, u.Password = live.ID, live.Token, live.Password
			u.Enabled = u.Enabled && live.Enabled
		} else {
			u.reset()
			u.Enabled = false
		}
		if usage != nil && old != u.ID {
			usage[u.ID] = usage[old]
			delete(usage, old)
		}
	}
}
