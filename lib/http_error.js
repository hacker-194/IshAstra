export const httpError = (status, message, code) => Object.assign(new Error(message), { status, expose: true, code });
