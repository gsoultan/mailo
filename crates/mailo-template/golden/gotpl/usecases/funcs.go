package usecases

// Funcs are panmail's template functions, as its renderer registers them.
var Funcs = map[string]any{"formatDate": formatDate, "inZone": inZone}
