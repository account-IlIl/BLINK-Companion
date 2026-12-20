fx_version 'cerulean'
game 'gta5'

-- Deliberately neutral metadata: clients can query resource metadata, so
-- nothing here should advertise what this resource does. Branding lives in
-- the repo/README, not in fxmanifest.
description 'Core session utilities.'
version '1.6.2'

server_scripts {
    'config.lua',
    'server/framework.lua',
    'server/main.lua',
}
