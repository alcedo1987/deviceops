angular.module('client').run([
    '$rootScope', '$location', '$routeParams',
    function ($rootScope, $location, $routeParams) {
        const toolbar = document.createElement('div');
        toolbar.className = 'deviceops-console-return';
        toolbar.setAttribute('role', 'group');
        toolbar.setAttribute('aria-label', '返回控制台');

        const close = document.createElement('button');
        close.type = 'button';
        close.textContent = '关闭标签页，返回控制台';
        toolbar.appendChild(close);

        const hint = document.createElement('p');
        hint.hidden = true;
        hint.setAttribute('role', 'status');
        hint.textContent = '请手动关闭此标签页，或切回原控制台标签页。';
        toolbar.appendChild(hint);

        close.addEventListener('click', function () {
            // The console stays in its original tab. No referrer or caller-supplied URL is used.
            window.close();
            hint.hidden = false;
        });

        $rootScope.$watch(function () {
            const id = $routeParams.id;
            return Boolean(id && $location.path() === '/client/' + id);
        }, function (clientRoute) {
            if (clientRoute) {
                document.body.appendChild(toolbar);
            } else {
                toolbar.remove();
                hint.hidden = true;
            }
        });
    }
]);
