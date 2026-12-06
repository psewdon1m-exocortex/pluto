package telegram

import (
	"encoding/json"
	"slices"
	"strings"
)

type sindriInput struct {
	Name        string `json:"name"`
	Key         string `json:"key"`
	Type        string `json:"type"`
	Description string `json:"description"`
	Required    *bool  `json:"required"`
	Secret      bool   `json:"secret"`
	Sensitive   bool   `json:"sensitive"`
}

// Old Sindri builds can return just field names in an input_required result.
func decodeSindriParameters(data json.RawMessage, requiredByDefault bool) []Parameter {
	var entries []json.RawMessage
	if json.Unmarshal(data, &entries) != nil || len(entries) > 64 {
		return nil
	}
	fields := make([]Parameter, 0, len(entries))
	for _, entry := range entries {
		var item sindriInput
		if err := json.Unmarshal(entry, &item); err != nil {
			if !requiredByDefault || json.Unmarshal(entry, &item.Name) != nil {
				continue
			}
		}
		name := item.Name
		if name == "" {
			name = item.Key
		}
		if !referenceName.MatchString(name) {
			continue
		}
		kind := strings.ToLower(cleanSnippet(item.Type, 24))
		required := requiredByDefault
		if item.Required != nil {
			required = *item.Required
		}
		field := Parameter{
			Name: name, Type: kind, Description: cleanSnippet(item.Description, 160), Required: required,
			Secret: item.Secret || item.Sensitive || kind == "password" || kind == "secret" || isSecretKey(name),
		}
		fields = mergeParameters(fields, []Parameter{field})
	}
	return fields
}

func mergeParameters(base, additions []Parameter) []Parameter {
	all := slices.Clone(base)
	for _, incoming := range additions {
		i := slices.IndexFunc(all, func(field Parameter) bool { return field.Name == incoming.Name })
		if i < 0 {
			all = append(all, incoming)
			continue
		}
		all[i] = mergeParameter(all[i], incoming)
	}
	return all
}

func mergeParameter(current, incoming Parameter) Parameter {
	if incoming.Type != "" {
		current.Type = incoming.Type
	}
	if incoming.Description != "" {
		current.Description = incoming.Description
	}
	current.Required = current.Required || incoming.Required
	current.Secret = current.Secret || incoming.Secret
	return current
}

func parameterSecrets(base []string, fields []Parameter) []string {
	names := slices.Clone(base)
	for _, field := range fields {
		if field.Secret && !slices.Contains(names, field.Name) {
			names = append(names, field.Name)
		}
	}
	slices.Sort(names)
	return names
}
