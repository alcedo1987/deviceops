angular.module('client').run([
    '$rootScope', '$location', '$routeParams', 'guacClientManager', 'ManagedClientState',
    function ($rootScope, $location, $routeParams, guacClientManager, ManagedClientState) {
        const toolbar = document.createElement('div');
        toolbar.className = 'deviceops-android-nav';
        toolbar.setAttribute('role', 'group');
        toolbar.setAttribute('aria-label', 'Android 导航');

        function connectedClient() {
            const id = $routeParams.id;
            if (!id || $location.path() !== '/client/' + id ||
                    $location.search().deviceops_android_controls !== id) return null;
            const group = guacClientManager.getManagedClientGroup(id);
            if (!group.attached || group.clients.length !== 1) return null;
            const managed = group.clients[0];
            return managed.clientState.connectionState === ManagedClientState.ConnectionState.CONNECTED
                ? managed.client : null;
        }

        const buttons = [
            ['返回', 0x1008ff26],  // XF86Back
            ['主页', 0x1008ff18],  // XF86HomePage
            ['最近任务', 0x1008ff7f]  // XF86TaskPane
        ];
        for (const [label, keysym] of buttons) {
            const button = document.createElement('button');
            button.type = 'button';
            button.textContent = label;
            button.addEventListener('click', function () {
                const client = connectedClient();
                if (client) {
                    client.sendKeyEvent(1, keysym);
                    client.sendKeyEvent(0, keysym);
                }
            });
            toolbar.appendChild(button);
        }

        $rootScope.$watch(connectedClient, function (client) {
            if (client) document.body.appendChild(toolbar);
            else toolbar.remove();
        });
    }
]);
